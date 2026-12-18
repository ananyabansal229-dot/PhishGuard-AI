
import pytest

from backend.risk.risk_engine import (
    classify_risk,
    assess_result
)


def make_result(
    scan_type="url",
    score=20,
    verdict="No phishing detected by the model"
):

    return {
        "scan_type": scan_type,
        "verdict": verdict,
        "risk_score": score,
        "reasons": [
            "Sample detection indicator."
        ]
    }


@pytest.mark.parametrize(
    "score,expected",
    [
        (0, "Low"),
        (15, "Low"),
        (29.99, "Low"),
        (30, "Medium"),
        (59.99, "Medium"),
        (60, "High"),
        (79.99, "High"),
        (80, "Critical"),
        (100, "Critical")
    ]
)
def test_risk_classification(score, expected):

    assert classify_risk(score) == expected


def test_invalid_negative_score():

    with pytest.raises(ValueError):

        classify_risk(-1)


def test_invalid_score_above_100():

    with pytest.raises(ValueError):

        classify_risk(101)


@pytest.mark.parametrize(
    "scan_type",
    ["url", "email", "message"]
)
def test_all_detection_types(scan_type):

    result = assess_result(
        make_result(
            scan_type=scan_type,
            score=75,
            verdict="Potential phishing"
        )
    )

    assert result["scan_type"] == scan_type

    assert result["risk_level"] == "High"

    assert result["is_flagged"] is True


def test_low_risk_result():

    result = assess_result(
        make_result(
            score=10
        )
    )

    assert result["risk_level"] == "Low"

    assert result["is_flagged"] is False


def test_critical_risk_result():

    result = assess_result(
        make_result(
            score=90,
            verdict="Potential phishing"
        )
    )

    assert result["risk_level"] == "Critical"

    assert result["is_flagged"] is True


def test_missing_required_field():

    with pytest.raises(ValueError):

        assess_result({
            "scan_type": "url",
            "risk_score": 50
        })


def test_invalid_detection_type():

    with pytest.raises(ValueError):

        assess_result(
            make_result(
                scan_type="unknown"
            )
        )


def test_invalid_reasons():

    result = make_result()

    result["reasons"] = "Invalid reasons"

    with pytest.raises(ValueError):

        assess_result(result)


def test_assessment_version():

    result = assess_result(
        make_result()
    )

    assert result["assessment_version"] == "1.0.0"
