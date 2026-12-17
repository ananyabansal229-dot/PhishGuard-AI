
import argparse
from pathlib import Path

import joblib
import pandas as pd

from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.feature_union import FeatureUnion
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import classification_report
from sklearn.model_selection import train_test_split
from sklearn.pipeline import Pipeline

from backend.ml.text_features import normalize_email_text


ROOT_DIR = Path(__file__).resolve().parents[2]

DATASET_PATH = ROOT_DIR / "datasets" / "email_dataset.csv"

MODEL_DIR = ROOT_DIR / "backend" / "models"

MODEL_PATH = MODEL_DIR / "email_model.joblib"


REQUIRED_COLUMNS = [
    "sender",
    "subject",
    "body",
    "label"
]


def load_email_dataset(path):

    if not path.exists():

        raise FileNotFoundError(
            f"Email dataset not found: {path}"
        )

    df = pd.read_csv(path)

    if not set(REQUIRED_COLUMNS).issubset(df.columns):

        raise ValueError(
            "Dataset must contain sender, subject, body and label."
        )

    df = df[REQUIRED_COLUMNS].copy()

    for column in ["sender", "subject", "body"]:

        df[column] = df[column].fillna("").astype(str)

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

    df["text"] = df.apply(
        lambda row: normalize_email_text(
            row["sender"],
            row["subject"],
            row["body"]
        ),
        axis=1
    )

    df = df[df["text"].str.strip() != ""]

    df = df.drop_duplicates(subset=["text"])

    if set(df["label"].unique()) != {0, 1}:

        raise ValueError(
            "Both legitimate and phishing examples are required."
        )

    if df["label"].value_counts().min() < 2:

        raise ValueError(
            "Each class requires at least two examples."
        )

    return df


def build_email_pipeline():

    text_features = FeatureUnion([
        (
            "word_features",
            TfidfVectorizer(
                analyzer="word",
                ngram_range=(1, 2),
                max_features=30000,
                sublinear_tf=True,
                strip_accents="unicode",
                min_df=2
            )
        ),
        (
            "character_features",
            TfidfVectorizer(
                analyzer="char",
                ngram_range=(3, 5),
                max_features=20000,
                sublinear_tf=True,
                min_df=2
            )
        )
    ])

    pipeline = Pipeline([
        ("features", text_features),

        (
            "classifier",
            LogisticRegression(
                max_iter=1000,
                class_weight="balanced",
                random_state=42
            )
        )
    ])

    return pipeline


def train_email_model(dataset_path=DATASET_PATH):

    print("Loading email dataset...")

    df = load_email_dataset(dataset_path)

    print(f"Total emails: {len(df)}")

    X = df["text"]

    y = df["label"]

    X_train, X_test, y_train, y_test = train_test_split(
        X,
        y,
        test_size=0.20,
        random_state=42,
        stratify=y
    )

    print("Building email classification pipeline...")

    pipeline = build_email_pipeline()

    print("Training Logistic Regression model...")

    pipeline.fit(
        X_train,
        y_train
    )

    predictions = pipeline.predict(X_test)

    print("\nEMAIL MODEL EVALUATION")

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

    MODEL_DIR.mkdir(
        parents=True,
        exist_ok=True
    )

    bundle = {
        "model": pipeline,
        "version": "1.0.0",
        "classes": [0, 1],
        "description": "Email phishing classification model"
    }

    joblib.dump(
        bundle,
        MODEL_PATH
    )

    print("\nTraining completed!")

    print(f"Saved model: {MODEL_PATH}")

    return pipeline


if __name__ == "__main__":

    parser = argparse.ArgumentParser()

    parser.add_argument(
        "--dataset",
        type=Path,
        default=DATASET_PATH
    )

    args = parser.parse_args()

    train_email_model(args.dataset)
