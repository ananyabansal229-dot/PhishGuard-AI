
from functools import lru_cache
from pathlib import Path

import joblib

from backend.ml.text_features import (
    normalize_email_text,
    get_email_indicators
)


ROOT_DIR = Path(__file__).resolve().parents[2]

MODEL_PATH = ROOT_DIR / "backend" / "models" / "email_model.joblib"


@lru_cache(maxsize=1)
def load_email_model():

    if not MODEL_PATH.exists():

        raise FileNotFoundError(
            "Email model has not been trained."
        )

    return joblib.load(MODEL_PATH)


def analyze_email(
    sender: str,
    subject: str,
    body: str
):

    text = normalize_email_text(
        sender,
        subject,
        body
    )

    if not text.strip():

        raise ValueError(
            "Email content cannot be empty."
        )

    bundle = load_email_model()

    model = bundle["model"]

    prediction = int(
        model.predict([text])[0]
    )

    probabilities = model.predict_proba([text])[0]

    class_probabilities = dict(
        zip(
            model.classes_,
            probabilities
        )
    )

    phishing_score = round(
        float(class_probabilities.get(1, 0.0) * 100),
        2
    )

    indicators = get_email_indicators(
        sender,
        subject,
        body
    )

    if prediction == 1:

        verdict = "Potential phishing"

        recommendation = (
            "Treat this email with caution. "
            "Verify the sender through an independent channel "
            "before acting on its contents."
        )

    else:

        verdict = "No phishing detected by the model"

        recommendation = (
            "The model did not classify this email as phishing. "
            "This does not guarantee that it is legitimate."
        )

    if phishing_score >= 80:

        risk_level = "Critical"

    elif phishing_score >= 60:

        risk_level = "High"

    elif phishing_score >= 30:

        risk_level = "Medium"

    else:

        risk_level = "Low"

    return {
        "scan_type": "email",
        "verdict": verdict,
        "risk_score": phishing_score,
        "risk_level": risk_level,
        "reasons": indicators,
        "recommendation": recommendation
    }
