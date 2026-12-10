import re
import unicodedata
from typing import Dict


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