
from functools import lru_cache
from pathlib import Path

import joblib

from backend.ml.message_features import (
    normalize_message,
    get_message_indicators
)


ROOT_DIR = Path(__file__).resolve().parents[2]

MODEL_PATH = (
    ROOT_DIR
    / "backend"
    / "models"
    / "message_model.joblib"
)


@lru_cache(maxsize=1)
def load_message_model():

    if not MODEL_PATH.exists():

        raise FileNotFoundError(
            "Message model has not been trained."
        )

    return joblib.load(MODEL_PATH)


def analyze_message(message: str):

    normalized_message = normalize_message(
        message
    )

    bundle = load_message_model()

    model = bundle["model"]

    prediction = int(
        model.predict(
            [normalized_message]
        )[0]
    )

    probabilities = model.predict_proba(
        [normalized_message]
    )[0]

    class_probabilities = dict(
        zip(
            model.classes_,
            probabilities
        )
    )

    phishing_score = round(
        float(
            class_probabilities.get(1, 0.0) * 100
        ),
        2
    )

    indicators = get_message_indicators(
        normalized_message
    )

    if prediction == 1:

        verdict = "Potential phishing"

        recommendation = (
            "Treat this message with caution. "
            "Do not follow suspicious links or share "
            "sensitive information. Verify the sender "
            "through an independent channel."
        )

    else:

        verdict = "No phishing detected by the model"

        recommendation = (
            "The model did not classify this message "
            "as phishing. This does not guarantee "
            "that the message is legitimate."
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

        "scan_type": "message",

        "verdict": verdict,

        "risk_score": phishing_score,

        "risk_level": risk_level,

        "reasons": indicators,

        "recommendation": recommendation

    }
