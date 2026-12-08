
from urllib.parse import urlsplit
import ipaddress
import re


MAX_URL_LENGTH = 2048

SUSPICIOUS_KEYWORDS = {
    "login",
    "verify",
    "verification",
    "secure",
    "update",
    "account",
    "kyc",
    "wallet",
    "payment",
    "refund",
    "claim",
    "urgent",
    "suspended",
    "confirm",
}

URL_SHORTENERS = {
    "bit.ly",
    "tinyurl.com",
    "t.co",
    "shorturl.at",
    "is.gd",
    "cutt.ly",
    "rebrand.ly",
}

BRAND_DOMAINS = {
    "sbi": ("sbi.co.in", "onlinesbi.sbi"),
    "hdfc": ("hdfcbank.com",),
    "icici": ("icicibank.com",),
    "axis": ("axisbank.com",),
    "paytm": ("paytm.com",),
    "uidai": ("uidai.gov.in",),
    "npci": ("npci.org.in",),
}


def _analyze_url_rules(raw_url: str) -> dict:
    """
    Analyze URL structure without visiting the destination.

    This is a rule-based research baseline, not a trained ML model.
    It does not check live reputation, redirects, domain age,
    website content, or campaign relationships.
    """

    url = (raw_url or "").strip()

    reasons = []
    unverified = [
        "Live domain reputation was not checked.",
        "Redirect destination was not checked.",
        "Website content was not opened or analyzed.",
        "Domain registration age was not checked.",
        "Campaign relationships were not evaluated.",
    ]

    next_steps = [
        "Do not enter passwords, OTPs, UPI PINs, or banking details on an unverified website.",
        "If the message claims to be from an organization, open its official app or website separately.",
    ]

    if not url:
        return {
            "verdict": "Cannot determine",
            "reasons": ["No URL was provided for analysis."],
            "unverified": unverified,
            "nextSteps": next_steps,
        }

    if len(url) > MAX_URL_LENGTH:
        return {
            "verdict": "Suspicious",
            "reasons": [
                f"The URL is unusually long ({len(url)} characters)."
            ],
            "unverified": unverified,
            "nextSteps": next_steps,
        }

    if any(ord(char) < 32 for char in url):
        return {
            "verdict": "Suspicious",
            "reasons": ["The URL contains control characters."],
            "unverified": unverified,
            "nextSteps": next_steps,
        }

    # Allow users to enter a domain without explicitly typing https://
    candidate = url

    if not re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", candidate):
        candidate = "https://" + candidate

    try:
        parsed = urlsplit(candidate)
        hostname = parsed.hostname
    except ValueError:
        hostname = None
        parsed = None

    if not parsed or not hostname:
        return {
            "verdict": "Suspicious",
            "reasons": [
                "The URL could not be parsed into a valid hostname."
            ],
            "unverified": unverified,
            "nextSteps": next_steps,
        }

    hostname = hostname.lower().rstrip(".")

    # Only HTTP and HTTPS are accepted for website URL analysis.
    if parsed.scheme.lower() not in {"http", "https"}:
        reasons.append(
            f"The URL uses an unsupported scheme: {parsed.scheme}."
        )

    # HTTPS is preferable, but HTTP alone does not prove phishing.
    if parsed.scheme.lower() == "http":
        reasons.append(
            "The URL uses HTTP instead of encrypted HTTPS."
        )

    # Credentials inside a URL can disguise the actual destination.
    if parsed.username is not None or parsed.password is not None:
        reasons.append(
            "The URL contains embedded username or password information."
        )

    # Check whether the hostname is an IP address.
    try:
        ipaddress.ip_address(hostname)
        is_ip_address = True
    except ValueError:
        is_ip_address = False

    if is_ip_address:
        reasons.append(
            "The destination uses an IP address instead of a domain name."
        )

    # Convert internationalized domain names to ASCII for inspection.
    try:
        ascii_hostname = hostname.encode("idna").decode("ascii")
    except UnicodeError:
        ascii_hostname = hostname

    if "xn--" in ascii_hostname:
        reasons.append(
            "The domain contains an internationalized/punycode label. "
            "This can be legitimate, but may also be used for lookalike domains."
        )

    # Check hostname structure.
    hostname_parts = hostname.split(".")

    if len(hostname_parts) > 4:
        reasons.append(
            "The hostname contains an unusually large number of subdomain labels."
        )

    # Keyword checks are weak indicators, not proof of phishing.
    keyword_matches = sorted(
        keyword
        for keyword in SUSPICIOUS_KEYWORDS
        if keyword in hostname
    )

    if keyword_matches:
        reasons.append(
            "The hostname contains security-sensitive words: "
            + ", ".join(keyword_matches)
            + ". These words alone do not prove phishing."
        )

    # URL shorteners hide the final destination.
    if hostname in URL_SHORTENERS:
        reasons.append(
            "The URL uses a known URL-shortening domain, "
            "so the final destination is not visible from this link alone."
        )

    # A long hostname can be harder for users to inspect.
    if len(hostname) > 60:
        reasons.append(
            "The hostname is unusually long and may be difficult to inspect."
        )

    if reasons:
        verdict = "Suspicious"
    else:
        verdict = "Cannot determine"
        reasons.append(
            "No obvious structural warning was detected. "
            "This does not establish that the website is safe."
        )

    return {
        "verdict": verdict,
        "reasons": reasons,
        "unverified": unverified,
        "nextSteps": next_steps,
    }


def analyze_url(raw_url: str) -> dict:
    """Return a structured, conservative assessment without making network requests."""
    url = (raw_url or "").strip()
    result = _analyze_url_rules(url)
    candidate = url
    if candidate and not re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", candidate):
        candidate = "https://" + candidate
    try:
        parsed = urlsplit(candidate)
        hostname = (parsed.hostname or "").lower().rstrip(".") or None
    except ValueError:
        parsed, hostname = None, None
    indicators = [{"kind": "url_structure", "value": reason} for reason in result["reasons"] if result["verdict"] == "Suspicious"]
    if hostname:
        try:
            ip = ipaddress.ip_address(hostname)
        except ValueError:
            if hostname in {"localhost", "metadata.google.internal"} or hostname.endswith((".localhost", ".local", ".internal")):
                message = "URL points to a local or internal host."
                indicators.append({"kind": "non_public_destination", "value": message})
                result["reasons"].append(message)
                result["verdict"] = "Suspicious"
        else:
            if not ip.is_global:
                message = "URL points to a non-public IP address."
                indicators.append({"kind": "non_public_destination", "value": message})
                result["reasons"].append(message)
                result["verdict"] = "Suspicious"
        for brand, official_hosts in BRAND_DOMAINS.items():
            if brand in hostname and not any(hostname == official or hostname.endswith("." + official) for official in official_hosts):
                message = f"The hostname contains the {brand.upper()} brand name outside its listed official domains."
                indicators.append({"kind": "brand_lookalike", "value": message})
                result["reasons"].append(message)
                result["verdict"] = "Suspicious"
    structured = {
        "verdict": result["verdict"],
        "evidence": {
            "hostname": hostname,
            "scheme": parsed.scheme.lower() if parsed else None,
            "indicators": indicators,
            "checks": ["url_syntax", "scheme", "embedded_credentials", "ip_literal", "punycode", "hostname_shape", "suspicious_terms", "known_shortener"],
        },
        "explanation": result["reasons"],
        "reliability": {
            "abstained": result["verdict"] == "Cannot determine",
            "confidence": None,
            "model_available": False,
            "model_message": "ML model inference is currently unavailable",
            "url_fetched": False,
            "redirects_checked": False,
            "live_reputation_checked": False,
            "limitations": result["unverified"],
        },
        "next_steps": result["nextSteps"],
    }
    # Keep verdict labels consistent with the persisted API contract.
    if structured["verdict"] == "Cannot determine":
        structured["verdict"] = "Cannot Determine"
    return structured
