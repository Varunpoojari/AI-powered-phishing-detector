# Phishing Email Detector

A rule-based Python tool that scores an email for signs of phishing. It uses keyword patterns, link checks and email headers. There is no trained model in this version, despite the repository name.

## What it checks

- **Wording:** phrases such as "verify your account" or "password expired", including ones hidden with zero-width characters, fullwidth letters or HTML tags
- **Links:** visible address that differs from the real destination, IP-address and internationalised (punycode or Unicode) hosts, and `user@host` tricks
- **Headers in `.eml` files:** a Reply-To domain that differs from the sender's, and SPF, DKIM or DMARC failures
- **Attachments in `.eml` files:** file types that run code, open a web page or mount a disk image (`.exe`, `.js`, `.html`, `.iso`, `.lnk` and similar), and names disguised as documents with a double extension (`invoice.pdf.exe`) or a right-to-left override character. Archives are not flagged.

Each sign adds to a risk score between 0 and 1, reported as Safe, Low, Medium or High.

## Run it

It needs Python 3.8 or later and no other packages.

```bash
git clone https://github.com/Varunpoojari/AI-powered-phishing-detector.git
cd AI-powered-phishing-detector
python3 src/phishing_detector.py                 # built-in sample
python3 src/phishing_detector.py message.eml     # your own messages
```

## Use it from Python

```python
from phishing_detector import PhishingDetector  # with src/ on PYTHONPATH

detector = PhishingDetector()
results = detector.analyze_email(email_content, email_metadata)
print(results)
```

## Limits

- The scores are set by hand, and I have not measured them on a real set of phishing emails.
- The wording checks are in English only.
- Look-alike letters from other alphabets in the text are not detected.
- A "Safe" result does not mean the email is safe.

## Test

```bash
pip install pytest
pytest
```

## License

[MIT](LICENSE)
