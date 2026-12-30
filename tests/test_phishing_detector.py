import os
import sys

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from email.message import EmailMessage  # noqa: E402

from phishing_detector import (  # noqa: E402
    PhishingDetector,
    find_link_indicators,
    main,
    read_eml,
)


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
        ("Log in at https://p\u0430ypal.com/login", "link_punycode_host"),
        ('<a href="https://\u0430pple.com/id">Apple ID</a>', "link_punycode_host"),
        ("Pay at https://mybank\u3002com/invoice", "link_punycode_host"),
        ("See https://mybank.com@evil.example/", "link_hidden_destination"),
        # A browser reads "\" as "/", so these open evil.example and 203.0.113.5
        ('<a href="https://evil.example\\.mybank.com/">mybank.com</a>', "link_text_mismatch"),
        ("Sign in at https://203.0.113.5\\.mybank.com/login", "link_to_ip_address"),
        # A browser also drops spaces around an href and reads "https:\\" as "https://"
        ('<a href=" https://evil.example/">www.mybank.com</a>', "link_text_mismatch"),
        ('<a href="https:\\\\evil.example/">www.mybank.com</a>', "link_text_mismatch"),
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


def eml(headers="", body="Hello, the meeting moved to 3pm."):
    return (
        "From: Accounts <billing@bank.example>\n"
        "Subject: Notice\n"
        f"{headers}"
        "Content-Type: text/plain; charset=utf-8\n\n"
        f"{body}\n"
    ).encode()


@pytest.mark.parametrize("content", [
    "Sign in at http://192.0.2.1.",
    "Sign in (http://192.0.2.1), then reply",
    "Sign in at http://3221225985/login",
    "Sign in at http://0xC0000201/",
    "Sign in at http://0300.0.2.1/",
    "Sign in at http://[2001:db8::1].",
])
def test_ip_links_are_reported_despite_punctuation_or_encoding(content):
    assert "link_to_ip_address" in find_link_indicators(content)


@pytest.mark.parametrize("content", [
    "Read http://example.com.",
    "Docs: http://2024.example.com/report",
    "See http://v2.example.org)",
])
def test_numbered_domain_names_are_not_ip_links(content):
    assert find_link_indicators(content) == []



def test_clean_message_has_no_header_indicators():
    assert read_eml(eml("Reply-To: help@mail.bank.example\n"))[2] == []


def test_reply_to_another_domain_is_flagged():
    assert read_eml(eml("Reply-To: help@evil.example\n"))[2] == ["reply_to_domain_mismatch"]


def test_every_reply_to_address_is_checked():
    # A reply goes to both, so listing the sender's own address first hides nothing
    for header in (
        "Reply-To: help@bank.example, collect@evil.example\n",
        "Reply-To: Bank <help@bank.example>, Ops <collect@evil.example>\n",
    ):
        assert read_eml(eml(header))[2] == ["reply_to_domain_mismatch"], header
    assert read_eml(eml("Reply-To: help@bank.example, team@mail.bank.example\n"))[2] == []


def test_authentication_failures_are_flagged():
    header = "Authentication-Results: mx.example; spf=fail; dkim=fail; dmarc=fail\n"

    assert read_eml(eml(header))[2] == ["spf_failed", "dkim_failed", "dmarc_failed"]


def test_only_the_topmost_authentication_results_header_is_trusted():
    headers = (
        "Authentication-Results: mx.example; dmarc=fail\n"
        "Authentication-Results: forged.example; dmarc=pass\n"
    )

    assert read_eml(eml(headers))[2] == ["dmarc_failed"]


def test_one_passing_dkim_signature_is_enough():
    header = "Authentication-Results: mx.example; dkim=fail; dkim=pass\n"

    assert read_eml(eml(header))[2] == []


def test_unknown_charset_still_reads_the_body():
    raw = eml(body="urgent").replace(b"charset=utf-8", b"charset=not-a-charset")

    assert "urgent" in read_eml(raw)[0]


def test_eml_files_are_scored_from_the_command_line(tmp_path, capsys):
    path = tmp_path / "message.eml"
    path.write_bytes(eml(
        "Authentication-Results: mx.example; dmarc=fail\n",
        body="URGENT: verify your account",
    ))

    assert main([str(path)]) == 0

    output = capsys.readouterr().out
    assert "Risk Level: High" in output
    assert "dmarc_failed" in output


def test_an_unreadable_file_is_skipped_and_the_rest_are_scored(tmp_path, capsys):
    good = tmp_path / "message.eml"
    good.write_bytes(eml(body="URGENT: verify your account"))

    status = main([str(tmp_path / "missing.eml"), str(tmp_path), str(good)])

    captured = capsys.readouterr()
    assert status == 1
    assert "Cannot read" in captured.err and "missing.eml" in captured.err
    assert f"== {good}" in captured.out and "Risk Level" in captured.out


@pytest.mark.parametrize(
    "html",
    [
        "<p>&#117;rgent</p>",
        "<p>ur<b></b>gent</p>",
        "<p>ur<!-- x -->gent</p>",
        '<p>u<span style="color:red">rge</span>nt</p>',
    ],
)
def test_keywords_split_by_markup_are_found(detector, html):
    assert detector.analyze_email(html, {})["suspicious_patterns_found"] == ["urgent"]


def test_block_elements_separate_words(detector):
    html = "<table><tr><td>Please verify</td><td>account</td></tr></table>"
    assert "verify.*account" in detector.analyze_email(html, {})["suspicious_patterns_found"]
    assert detector.analyze_email("<p>ins</p><p>urgent</p>", {})["suspicious_patterns_found"] == ["urgent"]
    assert detector.analyze_email("<p>ur</p><p>gent</p>", {})["suspicious_patterns_found"] == []


def test_angle_brackets_in_plain_text_do_not_hide_keywords(detector):
    text = "From: Support <urgent notice\nplease read"
    assert detector.analyze_email(text, {})["suspicious_patterns_found"] == ["urgent"]


def test_style_rules_are_not_displayed_text():
    html = '<a href="https://evil.example"><style>b{color:red}</style>https://bank.example</a>'
    assert find_link_indicators(html) == ["link_text_mismatch"]


@pytest.mark.parametrize(
    "html",
    [
        '<a href="https://evil.example">https://bank.example',
        '<a href="https://evil.example">https://bank.example<a href="https://evil.example">x</a>',
    ],
)
def test_links_without_a_closing_tag_are_checked(html):
    assert find_link_indicators(html) == ["link_text_mismatch"]


def with_attachments(*names):
    message = EmailMessage()
    message["From"] = "billing@shop.example"
    message["Subject"] = "Your invoice"
    message.set_content("Please find your invoice attached.")
    for name in names:
        message.add_attachment(b"data", maintype="application", subtype="octet-stream",
                               filename=name)
    return message.as_bytes()


def test_document_attachments_are_not_flagged():
    assert read_eml(with_attachments("invoice.pdf", "report.final.docx", "notes"))[2] == []


@pytest.mark.parametrize("name", ["setup.EXE", "invoice.js", "login.html", "scan.iso", "a.lnk"])
def test_attachments_that_run_or_open_pages_are_flagged(name):
    assert read_eml(with_attachments(name))[2] == ["dangerous_attachment"]


@pytest.mark.parametrize("name", ["invoice.pdf.exe", "photo.jpg .scr", "statement.pdf.html. "])
def test_document_extension_in_front_of_a_dangerous_one_is_flagged(name):
    assert read_eml(with_attachments(name))[2] == [
        "dangerous_attachment",
        "disguised_attachment_name",
    ]


def test_right_to_left_override_in_a_file_name_is_flagged():
    # Displays as "invoice_exe.pdf" but is "invoice_\u202efdp.exe"
    assert read_eml(with_attachments("invoice_\u202efdp.exe"))[2] == [
        "dangerous_attachment",
        "disguised_attachment_name",
    ]


def test_attachment_indicators_add_to_the_score(detector):
    content, metadata, indicators = read_eml(with_attachments("invoice.pdf.exe"))
    metadata["header_indicators"] = indicators

    result = detector.analyze_email(content, metadata)

    assert result["risk_score"] == pytest.approx(0.7)
    assert result["risk_level"] == "Medium"
