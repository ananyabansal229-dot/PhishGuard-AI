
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

from backend.ml.message_features import normalize_message


ROOT_DIR = Path(__file__).resolve().parents[2]

DATASET_PATH = ROOT_DIR / "datasets" / "message_dataset.csv"

MODEL_DIR = ROOT_DIR / "backend" / "models"

MODEL_PATH = MODEL_DIR / "message_model.joblib"


def load_message_dataset(path):

    if not path.exists():

        raise FileNotFoundError(
            f"Message dataset not found: {path}"
        )

    df = pd.read_csv(path)

    required_columns = {
        "message",
        "label"
    }

    if not required_columns.issubset(df.columns):

        raise ValueError(
            "Dataset must contain message and label columns."
        )

    df = df[["message", "label"]].copy()

    df["message"] = df["message"].fillna("").astype(str)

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

    df["message"] = df["message"].apply(
        normalize_message
    )

    df = df.drop_duplicates(
        subset=["message"]
    )

    if set(df["label"].unique()) != {0, 1}:

        raise ValueError(
            "Both classes are required."
        )

    if df["label"].value_counts().min() < 2:

        raise ValueError(
            "Each class needs at least two records."
        )

    return df


def build_message_pipeline():

    features = FeatureUnion([

        (
            "word_features",
            TfidfVectorizer(
                analyzer="word",
                ngram_range=(1, 2),
                max_features=20000,
                sublinear_tf=True,
                strip_accents="unicode",
                min_df=2
            )
        ),

        (
            "character_features",
            TfidfVectorizer(
                analyzer="char",
                ngram_range=(2, 5),
                max_features=15000,
                sublinear_tf=True,
                min_df=2
            )
        )

    ])

    pipeline = Pipeline([

        ("features", features),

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


def train_message_model(
    dataset_path=DATASET_PATH
):

    print("Loading message dataset...")

    df = load_message_dataset(
        dataset_path
    )

    print(
        f"Total messages: {len(df)}"
    )

    X = df["message"]

    y = df["label"]

    X_train, X_test, y_train, y_test = train_test_split(

        X,
        y,

        test_size=0.20,

        random_state=42,

        stratify=y

    )

    print("Building message classification pipeline...")

    model = build_message_pipeline()

    print("Training Logistic Regression model...")

    model.fit(
        X_train,
        y_train
    )

    predictions = model.predict(
        X_test
    )

    print("\nMESSAGE MODEL EVALUATION")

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

        "model": model,

        "version": "1.0.0",

        "classes": [0, 1],

        "description": (
            "SMS and text message phishing classifier"
        )

    }

    joblib.dump(
        bundle,
        MODEL_PATH
    )

    print("\nTraining completed!")

    print(
        f"Model saved at: {MODEL_PATH}"
    )

    return model


if __name__ == "__main__":

    parser = argparse.ArgumentParser()

    parser.add_argument(
        "--dataset",
        type=Path,
        default=DATASET_PATH
    )

    args = parser.parse_args()

    train_message_model(
        args.dataset
    )
