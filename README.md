# AI-Powered Phishing Email Detector

A Python-based tool that uses Natural Language Processing techniques to detect potential phishing attempts in emails.

## Features

- Analyzes email content for suspicious phrases
- Flags deceptive links: visible address that differs from the real destination, IP-address and punycode hosts, and `user@host` tricks
- Reads real `.eml` files and checks headers: Reply-To domain mismatch and SPF, DKIM or DMARC failures
- Provides risk scoring and classification
- Easy to use and extend

## Installation

1. Clone the repository:
```bash
git clone https://github.com/Varunpoojari/AI-powered-phishing-detector.git
cd AI-powered-phishing-detector
```

2. Run the detector:
```bash
python3 src/phishing_detector.py                 # built-in sample
python3 src/phishing_detector.py message.eml     # your own messages
```

## Usage

```python
from phishing_detector import PhishingDetector  # with src/ on PYTHONPATH

detector = PhishingDetector()
results = detector.analyze_email(email_content, email_metadata)
print(results)
```

## Contributing

Pull requests are welcome! For major changes, please open an issue first to discuss what you would like to change.

## License

[MIT](https://choosealicense.com/licenses/mit/)
