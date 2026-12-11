import ipaddress
import re
import unicodedata
from html.parser import HTMLParser
from typing import Dict, List, Tuple
from urllib.parse import urlsplit

URL_PATTERN = re.compile(r'\bhttps?://[^\s<>"\']+', re.IGNORECASE)
# Visible link text that itself reads as an address, e.g. "www.bank.com/login"
ADDRESS_TEXT = re.compile(r'^(?:https?://)?(?:[\w-]+\.)+[a-z]{2,}(?:[/?#:]\S*)?$', re.IGNORECASE)
LINK_SCORE = 0.3


class _AnchorCollector(HTMLParser):
    """Collect (href, visible text) for every anchor in an HTML email."""

    def __init__(self):
        super().__init__()
        self.anchors: List[Tuple[str, str]] = []
        self._href = None
        self._text: List[str] = []

    def handle_starttag(self, tag, attrs):
        if tag == "a":
            self._href = dict(attrs).get("href") or ""
            self._text = []

    def handle_data(self, data):
        if self._href is not None:
            self._text.append(data)

    def handle_endtag(self, tag):
        if tag == "a" and self._href is not None:
            self.anchors.append((self._href, "".join(self._text).strip()))
            self._href = None


def _split(url: str):
    try:
        return urlsplit(url if "://" in url else "//" + url)
    except ValueError:  # e.g. an unclosed IPv6 bracket
        return None


def _host(url: str) -> str:
    parts = _split(url)
    host = (parts.hostname or "") if parts else ""
    return host[4:] if host.startswith("www.") else host


def _same_site(shown: str, actual: str) -> bool:
    return shown == actual or actual.endswith("." + shown) or shown.endswith("." + actual)


def find_link_indicators(content: str) -> List[str]:
    """Return the labels of deceptive-link tricks found in a plain or HTML email."""
    collector = _AnchorCollector()
    collector.feed(content)
    collector.close()
    found = set()

    for href, text in collector.anchors:
        if href.lower().startswith(("http://", "https://")) and ADDRESS_TEXT.match(text):
            shown, actual = _host(text), _host(href)
            if shown and actual and not _same_site(shown, actual):
                found.add("link_text_mismatch")

    for url in URL_PATTERN.findall(content) + [href for href, _ in collector.anchors]:
        parts = _split(url)
        if not parts or parts.scheme.lower() not in ("http", "https") or not parts.hostname:
            continue
        host = parts.hostname
        try:
            ipaddress.ip_address(host)
            found.add("link_to_ip_address")
        except ValueError:
            if any(label.startswith("xn--") for label in host.split(".")):
                found.add("link_punycode_host")
        if "@" in parts.netloc:  # https://bank.com@evil.example goes to evil.example
            found.add("link_hidden_destination")

    return sorted(found)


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
        content = normalize_text(email_content)
        matches = []
        risk_score = 0.0
        
        for pattern, regex in self._compiled_patterns.items():
            if regex.search(content):
                matches.append(pattern)
                risk_score += 0.2

        # Links are checked on the original text: normalising lower-cases the
        # markup and is only meant for keyword matching
        for label in find_link_indicators(email_content):
            matches.append(label)
            risk_score += LINK_SCORE
        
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

def main():
    detector = PhishingDetector()
    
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
    
    results = detector.analyze_email(sample_email, sample_metadata)
    
    print("\nPhishing Detection Results:")
    print(f"Risk Level: {results['risk_level']}")
    print(f"Risk Score: {results['risk_score']:.2f}")
    print("Suspicious Patterns Found:", ", ".join(results['suspicious_patterns_found']))

if __name__ == "__main__":
    main()