from pathlib import Path
import joblib
import pandas as pd
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import accuracy_score, classification_report, confusion_matrix
from sklearn.model_selection import train_test_split
from sklearn.pipeline import Pipeline

# Project folders
SCRIPT_DIR = Path(__file__).resolve().parent        # .../data set/ml
DATASET_DIR = SCRIPT_DIR.parent                     # .../data set
DATASET_PATH = DATASET_DIR / "indian_job_scam_dataset.csv"
MODEL_PATH = SCRIPT_DIR / "scam_model.joblib"


def main() -> None:
    if not DATASET_PATH.exists():
        raise FileNotFoundError(f"Dataset not found at: {DATASET_PATH}")

    # Load & clean dataset
    data = pd.read_csv(DATASET_PATH)
    data = data.dropna(subset=["text", "label"]).copy()
    data["text"] = data["text"].astype(str).str.strip()
    data["label"] = data["label"].astype(str).str.lower().str.strip()
    data = data[data["text"] != ""]

    if data["label"].nunique() < 2:
        raise ValueError("Need at least 2 classes in 'label' to train the model.")

    X = data["text"]
    y = data["label"]

    # Split safely even if dataset is small
    value_counts = y.value_counts()
    can_stratify = len(data) >= 10 and value_counts.min() >= 2
    test_size = 0.2 if len(data) >= 10 else 0.25

    X_train, X_test, y_train, y_test = train_test_split(
        X,
        y,
        test_size=test_size,
        random_state=42,
        stratify=y if can_stratify else None,
    )

    # Build & train pipeline
    model = Pipeline(
        [
            ("tfidf", TfidfVectorizer(lowercase=True, ngram_range=(1, 2))),
            ("clf", LogisticRegression(max_iter=1000)),
        ]
    )

    model.fit(X_train, y_train)

    # Evaluate
    y_pred = model.predict(X_test)
    print(f"Accuracy: {accuracy_score(y_test, y_pred):.4f}")
    print("\nClassification Report:")
    print(classification_report(y_test, y_pred, zero_division=0))
    print("Confusion Matrix:")
    print(confusion_matrix(y_test, y_pred))

    # Save model
    joblib.dump(model, MODEL_PATH)
    print(f"\nModel saved to: {MODEL_PATH}")


if __name__ == "__main__":
    main()