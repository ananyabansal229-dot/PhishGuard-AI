
from pathlib import Path

import pandas as pd

from sklearn.metrics import (
    accuracy_score,
    classification_report,
    confusion_matrix,
    precision_score,
    recall_score,
    f1_score,
)

from sklearn.model_selection import train_test_split

from backend.ml.features import features_to_dataframe
from backend.ml.train_url import load_dataset, DATASET_PATH, MODEL_PATH


def evaluate_model():

    print("Loading dataset...")

    df = load_dataset(DATASET_PATH)

    X = features_to_dataframe(
        df["url"].tolist()
    )

    y = df["label"]

    _, X_test, _, y_test = train_test_split(
        X,
        y,
        test_size=0.20,
        random_state=42,
        stratify=y
    )

    # Reuse the exact saved model.
    import joblib

    if not MODEL_PATH.exists():
        raise FileNotFoundError(
            "Trained model not found. Train it first."
        )

    bundle = joblib.load(MODEL_PATH)

    model = bundle["model"]

    predictions = model.predict(X_test)

    print("\nMODEL EVALUATION")
    print("----------------------------")

    print(
        "Accuracy:",
        round(accuracy_score(y_test, predictions), 4)
    )

    print(
        "Precision:",
        round(
            precision_score(
                y_test,
                predictions,
                zero_division=0
            ),
            4
        )
    )

    print(
        "Recall:",
        round(
            recall_score(
                y_test,
                predictions,
                zero_division=0
            ),
            4
        )
    )

    print(
        "F1 Score:",
        round(
            f1_score(
                y_test,
                predictions,
                zero_division=0
            ),
            4
        )
    )

    print("\nClassification Report:")

    print(
        classification_report(
            y_test,
            predictions,
            target_names=[
                "Legitimate",
                "Phishing"
            ],
            zero_division=0
        )
    )

    print("Confusion Matrix:")

    print(
        confusion_matrix(
            y_test,
            predictions
        )
    )


if __name__ == "__main__":
    evaluate_model()
