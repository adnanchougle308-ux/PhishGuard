"""Evidence-first rule analyzers. No scores or model predictions are fabricated."""
from email import policy
from email.parser import BytesParser
import ipaddress
import re
from urllib.parse import urlsplit

import zxingcpp
from PIL import Image

from backend.url_analyzer import analyze_url

MAX_TEXT_LENGTH = 20_000
URL_PATTERN = re.compile(r"(?i)(?:https?://|www\.)[^\s<>\"']{1,2048}|\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?:com|net|org|in|co\.in|gov\.in|xyz|info|site|online|app)(?:/[^\s<>\"']*)?")
PRESSURE_TERMS = ("urgent", "blocked", "suspended", "verify", "kyc", "expire", "prize", "refund", "otp", "upi pin", "account will")


def extract_urls(text: str) -> list[str]:
    found = []
    for match in URL_PATTERN.findall(text or ""):
        value = match.rstrip(".,!?;:)]}")
        if value.lower().startswith("www."):
            value = "https://" + value
        if value not in found:
            found.append(value)
    return found[:50]


def redact_url(raw_url: str) -> str:
    """Keep the scheme and host as evidence while dropping potentially sensitive paths and query values."""
    value = raw_url.strip()
    if not re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", value):
        value = "https://" + value
    try:
        parsed = urlsplit(value)
        host = parsed.hostname
        if not host:
            return "[invalid URL redacted]"
        port = f":{parsed.port}" if parsed.port is not None else ""
        return f"{parsed.scheme.lower()}://{host.lower()}{port}/[path redacted]"
    except ValueError:
        return "[invalid URL redacted]"


def _hostname(url: str) -> str | None:
    value = url.strip()
    if not re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", value):
        value = "https://" + value
    try:
        parsed = urlsplit(value)
        return (parsed.hostname or "").lower().rstrip(".") or None
    except ValueError:
        return None


def analyze_sms(text: str) -> dict:
    if not text.strip():
        return {"verdict": "Cannot Determine", "evidence": {"urls": [], "indicators": []}, "explanation": ["No message text was provided."], "reliability": {"abstained": True, "confidence": None, "model_available": False}}
    if len(text) > MAX_TEXT_LENGTH:
        raise ValueError("Message text exceeds the 20,000 character limit.")
    urls = extract_urls(text)
    lower = text.lower()
    indicators = [{"kind": "pressure_language", "value": term} for term in PRESSURE_TERMS if term in lower]
    url_findings = [analyze_url(url) for url in urls]
    for url in urls:
        host = _hostname(url)
        if host:
            indicators.append({"kind": "linked_domain", "value": host})
    suspicious_link = any(result["verdict"] == "Suspicious" for result in url_findings)
    verdict = "Suspicious" if suspicious_link or (urls and indicators) else "Cannot Determine"
    explanation = []
    if indicators:
        explanation.append("The message contains observable pressure language or linked-domain indicators.")
    if urls:
        explanation.append("Extracted links were inspected structurally; destinations and live reputation were not fetched.")
    if not explanation:
        explanation.append("The message did not contain enough observable indicators for a reliable verdict.")
    return {
        "verdict": verdict,
        "evidence": {"urls": [redact_url(url) for url in urls], "indicators": indicators, "url_findings": url_findings},
        "explanation": explanation,
        "reliability": {"abstained": verdict == "Cannot Determine", "confidence": None, "model_available": False, "url_content_fetched": False},
    }


def analyze_email(raw: bytes) -> dict:
    message = BytesParser(policy=policy.default).parsebytes(raw)
    headers = {name: str(message.get(name))[:2048] for name in ("From", "Reply-To", "Return-Path", "Subject", "Authentication-Results") if message.get(name) is not None}
    body_parts: list[str] = []
    parts = message.walk() if message.is_multipart() else [message]
    for part in parts:
        if part.get_content_disposition() == "attachment":
            continue
        if part.get_content_type() not in {"text/plain", "text/html"}:
            continue
        try:
            body = part.get_content()
        except (LookupError, UnicodeDecodeError, AttributeError):
            continue
        if isinstance(body, str):
            # Extract only text; HTML is not rendered and remote resources are never loaded.
            body_parts.append(re.sub(r"(?is)<(script|style).*?>.*?</\1>", " ", body))
    body = "\n".join(body_parts)[:MAX_TEXT_LENGTH]
    urls = extract_urls(body)
    indicators = []
    if headers.get("From") and headers.get("Reply-To") and headers["From"].split("@")[-1].strip(" >") != headers["Reply-To"].split("@")[-1].strip(" >"):
        indicators.append({"kind": "from_reply_to_domain_mismatch", "value": "From and Reply-To domains differ."})
    auth = headers.get("Authentication-Results", "")
    for mechanism in ("spf", "dkim", "dmarc"):
        match = re.search(rf"\b{mechanism}\s*=\s*(pass|fail|softfail|neutral|none|temperror|permerror)\b", auth, re.I)
        if match:
            indicators.append({"kind": f"observed_{mechanism}_result", "value": match.group(1).lower(), "source": "unverified email header"})
    url_findings = [analyze_url(url) for url in urls]
    if any(item["kind"].startswith("observed_") and item["value"] in {"fail", "softfail", "permerror"} for item in indicators) or any(r["verdict"] == "Suspicious" for r in url_findings):
        verdict = "Suspicious"
    else:
        verdict = "Cannot Determine"
    explanation = ["Email headers and text body were parsed locally; attachments were not opened or executed and remote content was not loaded."]
    if not headers.get("Authentication-Results"):
        explanation.append("The message did not include Authentication-Results, so SPF, DKIM, and DMARC could not be verified.")
    if indicators:
        explanation.append("One or more sender-authentication or reply-routing indicators were present. Authentication-Results values came from the uploaded message and their provenance was not verified.")
    return {"verdict": verdict, "evidence": {"headers": headers, "urls": [redact_url(url) for url in urls], "indicators": indicators, "authentication_results_provenance_verified": False, "url_findings": url_findings}, "explanation": explanation, "reliability": {"abstained": verdict == "Cannot Determine", "confidence": None, "model_available": False, "remote_content_loaded": False}}


def analyze_qr(path) -> dict:
    try:
        with Image.open(path) as image:
            if image.width * image.height > 20_000_000:
                raise ValueError("QR image dimensions exceed the 20 megapixel limit.")
            image.load()
            codes = zxingcpp.read_barcodes(image)
    except ValueError:
        raise
    except Exception as exc:
        raise ValueError("The uploaded image could not be decoded as a supported QR image.") from exc
    if not codes:
        return {"verdict": "Cannot Determine", "evidence": {"payload_type": "unreadable", "urls": [], "indicators": []}, "explanation": ["No readable QR payload was found in the image."], "reliability": {"abstained": True, "confidence": None, "model_available": False}}
    payload = codes[0].text.strip()
    urls = extract_urls(payload)
    if urls:
        result = analyze_url(urls[0])
        result["evidence"].update({"payload_type": "url", "decoded_url": redact_url(urls[0]), "qr_count": len(codes)})
        result["explanation"].insert(0, "A URL was decoded from the QR image and inspected structurally without opening it.")
        return result
    return {"verdict": "Cannot Determine", "evidence": {"payload_type": "non_url", "payload_length": len(payload), "urls": [], "indicators": []}, "explanation": ["The QR code contains a non-URL payload; its contents were not stored or executed."], "reliability": {"abstained": True, "confidence": None, "model_available": False}}
