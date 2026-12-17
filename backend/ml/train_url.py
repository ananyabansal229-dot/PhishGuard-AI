
import argparse
from pathlib import Path

import joblib
import pandas as pd

from sklearn.ensemble import RandomForestClassifier
from sklearn.model_selection import train_test_split

from backend.ml.features import (
    FEATURE_COLUMNS,
    features_to_dataframe,
)


ROOT_DIR = Path(__file__).resolve().parents[2]

DATASET_PATH = ROOT_DIR / "datasets" / "url_dataset.csv"

MODEL_DIR = ROOT_DIR / "backend" / "models"

MODEL_PATH = MODEL_DIR / "url_model.joblib"


def load_dataset(dataset_path: Path) -> pd.DataFrame:

    if not dataset_path.exists():
        raise FileNotFoundError(
            f"Dataset not found: {dataset_path}"
        )

    df = pd.read_csv(dataset_path)

    required_columns = {"url", "label"}

    if not required_columns.issubset(df.columns):
        raise ValueError(
            "Dataset must contain url and label columns."
        )

    df = df[["url", "label"]].dropna()

    df["url"] = df["url"].astype(str).str.strip()

    df = df[df["url"] != ""]

    df["label"] = pd.to_numeric(
        df["label"],
        errors="coerce"
    )

    df = df.dropna(subset=["label"])

    if not df["label"].isin([0, 1]).all():
        raise ValueError(
            "Labels must be 0 (legitimate) or 1 (phishing)."
        )

    df["label"] = df["label"].astype(int)

    # Remove exact duplicate URLs.
    df = df.drop_duplicates(subset=["url"])

    if set(df["label"].unique()) != {0, 1}:
        raise ValueError(
            "Dataset must contain both legitimate and phishing URLs."
        )

    if df["label"].value_counts().min() < 2:
        raise ValueError(
            "Each class needs at least two records."
        )

    return df


def train_model(dataset_path: Path = DATASET_PATH):

    print("Loading URL dataset...")

    df = load_dataset(dataset_path)

    print(f"Total records: {len(df)}")

    print("Extracting URL features...")

    features = features_to_dataframe(
        df["url"].tolist()
    )

    labels = df["label"]

    X_train, X_test, y_train, y_test = train_test_split(
        features,
        labels,
        test_size=0.20,
        random_state=42,
        stratify=labels
    )

    print("Training Random Forest model...")

    model = RandomForestClassifier(
        n_estimators=200,
        max_depth=20,
        min_samples_leaf=2,
        class_weight="balanced",
        random_state=42,
        n_jobs=-1
    )

    model.fit(X_train, y_train)

    accuracy = model.score(X_test, y_test)

    MODEL_DIR.mkdir(
        parents=True,
        exist_ok=True
    )

    model_bundle = {
        "model": model,
        "feature_columns": FEATURE_COLUMNS,
        "version": "1.0.0"
    }

    joblib.dump(
        model_bundle,
        MODEL_PATH
    )

    print("\nTraining completed!")

    print(f"Model saved at: {MODEL_PATH}")

    print(f"Holdout accuracy: {accuracy:.4f}")

    print("Use evaluate.py for detailed evaluation.")

    return model, X_test, y_test


if __name__ == "__main__":

    parser = argparse.ArgumentParser()

    parser.add_argument(
        "--dataset",
        type=Path,
        default=DATASET_PATH
    )

    args = parser.parse_args()

    train_model(args.dataset)
