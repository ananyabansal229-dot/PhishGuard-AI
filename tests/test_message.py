
import pytest

from backend.ml.message_features import (
    normalize_message,
    get_message_indicators
)

from backend.schemas import MessageScanRequest


def test_message_normalization():

    result = normalize_message(
        "  Hello   user!  "
    )

    assert result == "Hello user!"


def test_empty_message_rejected():

    with pytest.raises(ValueError):

        normalize_message("   ")


def test_non_string_message_rejected():

    with pytest.raises(ValueError):

        normalize_message(None)


def test_long_message_rejected():

    with pytest.raises(ValueError):

        normalize_message(
            "A" * 10001
        )


def test_suspicious_phrase_detection():

    indicators = get_message_indicators(
        "Urgent action required. Verify your account."
    )

    assert len(indicators) > 0


def test_url_detection():

    indicators = get_message_indicators(
        "Please review https://example.com"
    )

    assert any(
        "link" in indicator.lower()
        for indicator in indicators
    )


def test_sensitive_information_indicator():

    indicators = get_message_indicators(
        "Please confirm your OTP."
    )

    assert any(
        "authentication" in indicator.lower()
        for indicator in indicators
    )


def test_message_request_validation():

    request = MessageScanRequest(
        message="This is a sample message."
    )

    assert request.message == "This is a sample message."


def test_message_request_length_validation():

    with pytest.raises(ValueError):

        MessageScanRequest(
            message="A" * 10001
        )


def test_indicators_return_list():

    indicators = get_message_indicators(
        "Your meeting is scheduled for tomorrow."
    )

    assert isinstance(
        indicators,
        list
    )
