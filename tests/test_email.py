
import pytest

from backend.ml.text_features import (
    normalize_email_text,
    get_email_indicators
)

from backend.schemas import EmailScanRequest


def test_email_text_normalization():

    result = normalize_email_text(
        "security@example.com",
        "Account update",
        "Please review your account."
    )

    assert "security@example.com" in result

    assert "Account update" in result

    assert "Please review your account." in result


def test_empty_fields_are_handled():

    result = normalize_email_text(
        "",
        "",
        "Hello there"
    )

    assert "Hello there" in result


def test_suspicious_wording_detection():

    indicators = get_email_indicators(
        "security@example.com",
        "Urgent action required",
        "Please verify your account."
    )

    assert len(indicators) > 0


def test_url_indicator():

    indicators = get_email_indicators(
        "support@example.com",
        "Important update",
        "Please review https://example.com"
    )

    assert any(
        "URLs" in indicator
        for indicator in indicators
    )


def test_empty_subject_indicator():

    indicators = get_email_indicators(
        "support@example.com",
        "",
        "Hello"
    )

    assert any(
        "subject" in indicator.lower()
        for indicator in indicators
    )


def test_email_request_validation():

    request = EmailScanRequest(
        sender="support@example.com",
        subject="Account update",
        body="Please review your account."
    )

    assert request.sender == "support@example.com"


def test_email_body_length_validation():

    with pytest.raises(ValueError):

        EmailScanRequest(
            sender="support@example.com",
            subject="Test",
            body="A" * 20001
        )


def test_email_indicators_return_list():

    indicators = get_email_indicators(
        "support@example.com",
        "Meeting reminder",
        "Our meeting is scheduled for tomorrow."
    )

    assert isinstance(indicators, list)
