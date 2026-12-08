from backend.analysis import analyze_email, analyze_sms, extract_urls
from backend.url_analyzer import analyze_url


def test_url_analyzer_abstains_without_evidence_and_flags_local_destination():
    ordinary = analyze_url("https://example.com")
    assert ordinary["verdict"] == "Cannot Determine"
    assert ordinary["reliability"]["confidence"] is None
    assert ordinary["reliability"]["url_fetched"] is False

    local = analyze_url("http://127.0.0.1/admin")
    assert local["verdict"] == "Suspicious"
    assert any(item["kind"] == "non_public_destination" for item in local["evidence"]["indicators"])

    lookalike = analyze_url("https://sbi-kyc.example.xyz/login")
    assert lookalike["verdict"] == "Suspicious"
    assert any(item["kind"] == "brand_lookalike" for item in lookalike["evidence"]["indicators"])


def test_sms_extracts_urls_and_keeps_findings_evidence_based():
    result = analyze_sms("Urgent: your account will be blocked. Verify at https://secure-login.example.xyz/kyc")
    assert result["verdict"] == "Suspicious"
    assert result["evidence"]["urls"] == ["https://secure-login.example.xyz/[path redacted]"]
    assert any(item["kind"] == "pressure_language" for item in result["evidence"]["indicators"])
    assert result["reliability"]["confidence"] is None


def test_email_parser_uses_headers_and_body_without_loading_remote_content():
    raw = (b"From: alerts@bank.example\r\nReply-To: collect@other.example\r\nSubject: Check\r\n"
           b"Authentication-Results: mx; dmarc=fail\r\nContent-Type: text/plain; charset=utf-8\r\n\r\n"
           b"Visit https://bank-login.example.xyz now")
    result = analyze_email(raw)
    assert result["verdict"] == "Suspicious"
    assert result["evidence"]["headers"]["From"] == "alerts@bank.example"
    assert result["evidence"]["urls"] == ["https://bank-login.example.xyz/[path redacted]"]
    assert result["reliability"]["remote_content_loaded"] is False


def test_extract_urls_deduplicates_and_trims_punctuation():
    assert extract_urls("See https://example.com/a. and https://example.com/a.") == ["https://example.com/a"]
