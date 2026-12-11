import os
import sys

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from phishing_detector import PhishingDetector  # noqa: E402


@pytest.fixture
def detector():
    return PhishingDetector()


def test_benign_email_is_safe(detector):
    result = detector.analyze_email("Lunch tomorrow at noon?", {})
    assert result["risk_level"] == "Safe"
    assert result["risk_score"] == 0.0
    assert result["suspicious_patterns_found"] == []


def test_matching_is_case_insensitive(detector):
    result = detector.analyze_email("URGENT notice", {})
    assert "urgent" in result["suspicious_patterns_found"]


def test_each_pattern_adds_score(detector):
    one = detector.analyze_email("urgent", {})
    two = detector.analyze_email("urgent and verify your account", {})
    assert two["risk_score"] > one["risk_score"]


def test_score_is_capped_at_one(detector):
    text = (
        "urgent: account will be suspended, verify your account, "
        "send banking details and credit card, click the link, "
        "limited time, password expired"
    )
    result = detector.analyze_email(text, {})
    assert result["risk_score"] == 1.0
    assert result["risk_level"] == "High"


@pytest.mark.parametrize(
    "text,level",
    [
        ("hello", "Safe"),
        ("urgent", "Safe"),  # 0.2 is below the Low threshold
        ("urgent, click the link", "Low"),  # 0.4
        ("urgent, click the link, limited time", "Medium"),  # 0.6
    ],
)
def test_risk_levels(detector, text, level):
    assert detector.analyze_email(text, {})["risk_level"] == level


def test_keywords_match_on_word_boundaries(detector):
    result = detector.analyze_email("The insurgent group was mentioned in the news", {})
    assert result["suspicious_patterns_found"] == []


def test_phrases_wrapped_across_lines_are_detected(detector):
    result = detector.analyze_email("Please verify your\naccount today", {})
    assert "verify.*account" in result["suspicious_patterns_found"]


def test_distant_terms_do_not_form_a_phrase(detector):
    filler = "x" * 200
    result = detector.analyze_email(f"verify {filler} account", {})
    assert "verify.*account" not in result["suspicious_patterns_found"]


@pytest.mark.parametrize(
    "text",
    [
        "ur\u200bgent",  # zero-width space
        "ur\u00adgent",  # soft hyphen
        "ur\u2060gent",  # word joiner
        "\uff35\uff32\uff27\uff25\uff2e\uff34",  # fullwidth letters
        "\U0001d42e\U0001d42b\U0001d420\U0001d41e\U0001d427\U0001d42d",  # math bold
    ],
)
def test_obfuscated_keywords_are_detected(detector, text):
    result = detector.analyze_email(text, {})
    assert result["suspicious_patterns_found"] == ["urgent"]


@pytest.mark.parametrize(
    "content,label",
    [
        ('<a href="https://evil.example/x">www.mybank.com</a>', "link_text_mismatch"),
        ('<A HREF="https://mybank.com.evil.example">https://mybank.com</A>', "link_text_mismatch"),
        ("Sign in at http://203.0.113.7/login today", "link_to_ip_address"),
        ("See https://xn--mybnk-3ve.example/", "link_punycode_host"),
        ("See https://mybank.com@evil.example/", "link_hidden_destination"),
    ],
)
def test_deceptive_links_are_reported(content, label):
    result = PhishingDetector().analyze_email(content, {})
    assert label in result["suspicious_patterns_found"]
    assert result["risk_level"] != "Safe"


@pytest.mark.parametrize(
    "content",
    [
        '<a href="https://www.mybank.com/login">mybank.com</a>',
        '<a href="https://secure.mybank.com/">mybank.com</a>',
        '<a href="https://news.example/story">Read the full story</a>',
        "Docs are at https://example.org/guide?mail=a@b.com",
        "Broken link http://[oops should not crash",
    ],
)
def test_ordinary_links_are_not_reported(content):
    assert PhishingDetector().analyze_email(content, {})["suspicious_patterns_found"] == []
