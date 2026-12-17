
import pytest

from backend.ml.features import (
    extract_features,
    normalize_url,
    get_detection_reasons,
)


def test_normalize_url_without_scheme():

    result = normalize_url("example.com")

    assert result == "http://example.com"


def test_normalize_https_url():

    result = normalize_url(
        "https://example.com/login"
    )

    assert result == "https://example.com/login"


def test_empty_url_rejected():

    with pytest.raises(ValueError):
        normalize_url("")


def test_invalid_scheme_rejected():

    with pytest.raises(ValueError):
        normalize_url("ftp://example.com")


def test_embedded_credentials_rejected():

    with pytest.raises(ValueError):
        normalize_url(
            "https://user:password@example.com"
        )


def test_invalid_hostname_rejected():

    with pytest.raises(ValueError):
        normalize_url("https:///login")


def test_url_features():

    features = extract_features(
        "https://example.com/login"
    )

    assert features["has_https"] == 1

    assert features["hostname_length"] > 0

    assert features["path_length"] > 0


def test_ip_address_detection():

    features = extract_features(
        "http://192.0.2.10/login"
    )

    assert features["has_ip_address"] == 1


def test_suspicious_keyword_detection():

    features = extract_features(
        "https://example.com/verify-account"
    )

    assert features["has_suspicious_keyword"] == 1


def test_detection_reasons():

    reasons = get_detection_reasons(
        "http://example.com/login"
    )

    assert isinstance(reasons, list)

    assert len(reasons) > 0
