
from pathlib import Path

import joblib

from backend.ml.features import (
    features_to_dataframe,
    get_detection_reasons,
    normalize_url,
)


ROOT_DIR = Path(__file__).resolve().parents[2]

MODEL_PATH = ROOT_DIR / "backend" / "models" / "url_model.joblib"


def load_url_model():

    if not MODEL_PATH.exists():
        raise FileNotFoundError(
            "URL detection model is not trained yet."
        )

    return joblib.load(MODEL_PATH)


def analyze_url(url: str):

    normalized_url = normalize_url(url)

    bundle = load_url_model()

    model = bundle["model"]

    feature_columns = bundle["feature_columns"]

    features = features_to_dataframe(
        [normalized_url]
    )

    features = features[feature_columns]

    prediction = int(model.predict(features)[0])

    probabilities = model.predict_proba(features)[0]

    class_probabilities = dict(
        zip(
            model.classes_,
            probabilities
        )
    )

    phishing_score = float(
        class_probabilities.get(1, 0.0) * 100
    )

    phishing_score = round(
        phishing_score,
        2
    )

    reasons = get_detection_reasons(
        normalized_url
    )

    if prediction == 1:

        verdict = "Potential phishing"

        recommendation = (
            "Avoid interacting with this URL. "
            "Verify the website independently."
        )

    else:

        verdict = "No phishing detected by the model"

        recommendation = (
            "No phishing classification was produced. "
            "This does not guarantee that the website is safe."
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
        "scan_type": "url",
        "verdict": verdict,
        "risk_score": phishing_score,
        "risk_level": risk_level,
        "reasons": reasons,
        "recommendation": recommendation
    }
