
import ipaddress
import re
from urllib.parse import urlsplit

import pandas as pd


FEATURE_COLUMNS = [
    "url_length",
    "hostname_length",
    "path_length",
    "query_length",
    "dot_count",
    "hyphen_count",
    "at_count",
    "slash_count",
    "question_count",
    "equal_count",
    "underscore_count",
    "percent_count",
    "digit_count",
    "subdomain_count",
    "has_https",
    "has_ip_address",
    "has_port",
    "has_suspicious_keyword",
    "has_shortener",
    "has_encoded_characters",
]


SUSPICIOUS_KEYWORDS = [
    "login",
    "verify",
    "account",
    "secure",
    "update",
    "password",
    "signin",
    "confirm",
    "banking",
    "wallet",
    "payment",
    "recover",
]

KNOWN_SHORTENERS = {
    "bit.ly",
    "tinyurl.com",
    "t.co",
    "is.gd",
    "cutt.ly",
    "shorturl.at",
}


def normalize_url(url: str) -> str:
    """
    Normalize URL text without opening or contacting the website.
    """

    value = url.strip()

    if not value:
        raise ValueError("URL cannot be empty.")

    if len(value) > 2048:
        raise ValueError("URL exceeds the maximum allowed length.")

    if any(ord(char) < 32 for char in value):
        raise ValueError("URL contains invalid control characters.")

    if not re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", value):
        value = "http://" + value

    parsed = urlsplit(value)

    if parsed.scheme.lower() not in {"http", "https"}:
        raise ValueError("Only HTTP and HTTPS URLs are supported.")

    if not parsed.hostname:
        raise ValueError("URL must contain a valid hostname.")

    if parsed.username or parsed.password:
        raise ValueError("URLs containing embedded credentials are rejected.")

    try:
        parsed.port
    except ValueError as exc:
        raise ValueError("URL contains an invalid port.") from exc

    return value


def extract_features(url: str) -> dict:
    """
    Extract numerical URL characteristics.
    Does not perform DNS lookups or visit the URL.
    """

    value = normalize_url(url)
    parsed = urlsplit(value)

    hostname = (parsed.hostname or "").lower()

    try:
        ipaddress.ip_address(hostname)
        has_ip = 1
    except ValueError:
        has_ip = 0

    labels = hostname.rstrip(".").split(".")

    suspicious_keyword = any(
        keyword in value.lower()
        for keyword in SUSPICIOUS_KEYWORDS
    )

    return {
        "url_length": len(value),
        "hostname_length": len(hostname),
        "path_length": len(parsed.path),
        "query_length": len(parsed.query),
        "dot_count": value.count("."),
        "hyphen_count": value.count("-"),
        "at_count": value.count("@"),
        "slash_count": value.count("/"),
        "question_count": value.count("?"),
        "equal_count": value.count("="),
        "underscore_count": value.count("_"),
        "percent_count": value.count("%"),
        "digit_count": sum(char.isdigit() for char in value),
        "subdomain_count": max(0, len(labels) - 2),
        "has_https": int(parsed.scheme.lower() == "https"),
        "has_ip_address": has_ip,
        "has_port": int(parsed.port is not None),
        "has_suspicious_keyword": int(suspicious_keyword),
        "has_shortener": int(hostname in KNOWN_SHORTENERS),
        "has_encoded_characters": int("%" in value),
    }


def features_to_dataframe(urls: list[str]) -> pd.DataFrame:
    """
    Convert a list of URLs into a feature dataframe.
    """

    rows = [
        extract_features(url)
        for url in urls
    ]

    return pd.DataFrame(
        rows,
        columns=FEATURE_COLUMNS
    )


def get_detection_reasons(url: str) -> list[str]:
    """
    Return understandable indicators.
    These are indicators, not proof of phishing.
    """

    value = normalize_url(url)
    parsed = urlsplit(value)

    hostname = (parsed.hostname or "").lower()
    reasons = []

    if parsed.scheme.lower() != "https":
        reasons.append("The URL does not use HTTPS.")

    if len(value) > 100:
        reasons.append("The URL is unusually long.")

    if "@" in value:
        reasons.append("The URL contains an @ character.")

    try:
        ipaddress.ip_address(hostname)
        reasons.append("The hostname is an IP address.")
    except ValueError:
        pass

    if any(
        keyword in value.lower()
        for keyword in SUSPICIOUS_KEYWORDS
    ):
        reasons.append("The URL contains a potentially sensitive keyword.")

    if hostname in KNOWN_SHORTENERS:
        reasons.append("The URL uses a known shortening service.")

    if value.count("-") >= 3:
        reasons.append("The URL contains multiple hyphens.")

    if "%" in value:
        reasons.append("The URL contains percent-encoded characters.")

    if not reasons:
        reasons.append(
            "No basic suspicious URL indicators were detected."
        )

    return reasons
