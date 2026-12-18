
from typing import Any


RISK_THRESHOLDS = {
    "Low": (0, 30),
    "Medium": (30, 60),
    "High": (60, 80),
    "Critical": (80, 101)
}


RECOMMENDATIONS = {
    "Low": (
        "No immediate phishing classification was produced. "
        "Remain cautious and verify unexpected requests."
    ),
    "Medium": (
        "Exercise caution. Independently verify the sender "
        "and avoid sharing sensitive information."
    ),
    "High": (
        "Potentially dangerous content detected. "
        "Avoid interacting with it until independently verified."
    ),
    "Critical": (
        "Strong phishing indicators detected. "
        "Do not interact with the content. "
        "Report it through an appropriate security channel."
    )
}


def classify_risk(score: float) -> str:
    """
    Convert a numeric detector score into a risk category.
    """

    if not 0 <= score <= 100:
        raise ValueError(
            "Risk score must be between 0 and 100."
        )

    for level, (lower, upper) in RISK_THRESHOLDS.items():

        if lower <= score < upper:
            return level

    return "Critical"


def assess_result(
    detector_result: dict[str, Any]
) -> dict[str, Any]:
    """
    Standardize a result from any PhishGuard detector.

    This function does not combine unrelated model scores.
    """

    required_fields = {
        "scan_type",
        "verdict",
        "risk_score",
        "reasons"
    }

    if not required_fields.issubset(detector_result):

        raise ValueError(
            "Detector result is missing required fields."
        )

    scan_type = detector_result["scan_type"]

    if scan_type not in {"url", "email", "message"}:

        raise ValueError(
            "Unsupported detection type."
        )

    try:

        score = float(
            detector_result["risk_score"]
        )

    except (TypeError, ValueError) as exc:

        raise ValueError(
            "Invalid detector risk score."
        ) from exc

    if not 0 <= score <= 100:

        raise ValueError(
            "Risk score must be between 0 and 100."
        )

    verdict = detector_result["verdict"]

    if not isinstance(verdict, str) or not verdict.strip():

        raise ValueError(
            "Invalid detector verdict."
        )

    reasons = detector_result["reasons"]

    if not isinstance(reasons, list):

        raise ValueError(
            "Detection reasons must be a list."
        )

    if not all(isinstance(item, str) for item in reasons):

        raise ValueError(
            "Every detection reason must be text."
        )

    risk_level = classify_risk(score)

    is_flagged = (
        verdict.lower().startswith("potential phishing")
    )

    if is_flagged:

        recommendation = RECOMMENDATIONS[risk_level]

    else:

        recommendation = (
            "The detector did not classify this input "
            "as phishing. This is not a safety guarantee. "
            "Remain cautious with unexpected requests."
        )

    return {
        "scan_type": scan_type,
        "verdict": verdict,
        "risk_score": round(score, 2),
        "risk_level": risk_level,
        "is_flagged": is_flagged,
        "reasons": reasons,
        "recommendation": recommendation,
        "assessment_version": "1.0.0"
    }
