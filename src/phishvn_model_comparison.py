
import json
import time
from pathlib import Path

import joblib
import numpy as np
import pandas as pd

from sklearn.ensemble import RandomForestClassifier, ExtraTreesClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import StandardScaler
from sklearn.metrics import (
    accuracy_score,
    precision_score,
    recall_score,
    f1_score,
    roc_auc_score,
    average_precision_score,
)


ROOT = Path(__file__).resolve().parents[1]

DATA_DIR = ROOT / "data" / "processed" / "phishvn_gold_silver"
MODEL_DIR = ROOT / "models"
REPORT_DIR = ROOT / "reports"

MODEL_DIR.mkdir(exist_ok=True)
REPORT_DIR.mkdir(exist_ok=True)


print("Loading training and validation data...")

train_df = pd.read_csv(DATA_DIR / "train.csv")
val_df = pd.read_csv(DATA_DIR / "val.csv")

excluded_columns = ["url", "label", "tier", "split"]
feature_columns = [
    column for column in train_df.columns
    if column not in excluded_columns
]

X_train = train_df[feature_columns]
y_train = train_df["label"].astype(int)

X_val = val_df[feature_columns]
y_val = val_df["label"].astype(int)

print(f"Training rows: {len(train_df)}")
print(f"Validation rows: {len(val_df)}")
print(f"Features: {len(feature_columns)}")


models = {
    "Logistic Regression": Pipeline([
        ("scaler", StandardScaler()),
        ("classifier", LogisticRegression(
            max_iter=2000,
            class_weight="balanced",
            random_state=42
        ))
    ]),

    "Random Forest": RandomForestClassifier(
        n_estimators=300,
        class_weight="balanced",
        random_state=42,
        n_jobs=-1
    ),

    "Extra Trees": ExtraTreesClassifier(
        n_estimators=300,
        class_weight="balanced",
        random_state=42,
        n_jobs=-1
    ),
}


results = []
trained_models = {}

print("\nStarting model comparison...\n")

for model_name, model in models.items():

    print(f"Training: {model_name}")
    start_time = time.time()

    model.fit(X_train, y_train)

    training_seconds = time.time() - start_time

    probabilities = model.predict_proba(X_val)[:, 1]

    predictions = (probabilities >= 0.5).astype(int)

    result = {
        "model": model_name,
        "accuracy": accuracy_score(y_val, predictions),
        "phishing_precision": precision_score(
            y_val, predictions, zero_division=0
        ),
        "phishing_recall": recall_score(
            y_val, predictions, zero_division=0
        ),
        "phishing_f1": f1_score(
            y_val, predictions, zero_division=0
        ),
        "roc_auc": roc_auc_score(y_val, probabilities),
        "pr_auc": average_precision_score(y_val, probabilities),
        "training_seconds": round(training_seconds, 3),
    }

    results.append(result)
    trained_models[model_name] = model

    print(
        f"  Accuracy: {result['accuracy']:.4f}\n"
        f"  Precision: {result['phishing_precision']:.4f}\n"
        f"  Recall: {result['phishing_recall']:.4f}\n"
        f"  F1: {result['phishing_f1']:.4f}\n"
        f"  ROC-AUC: {result['roc_auc']:.4f}\n"
        f"  PR-AUC: {result['pr_auc']:.4f}\n"
    )


results_df = pd.DataFrame(results)

results_df = results_df.sort_values(
    by="pr_auc",
    ascending=False
)

results_path = REPORT_DIR / "phishvn_model_comparison.csv"
results_df.to_csv(results_path, index=False)

print("Saving trained candidate models...")

for model_name, model in trained_models.items():

    safe_name = model_name.lower().replace(" ", "_")

    artifact = {
        "model": model,
        "feature_columns": feature_columns,
        "labels": ["benign", "phishing"],
        "dataset": "PhishVN Gold + Silver",
        "split": "official train and validation",
        "threshold": 0.5,
    }

    joblib.dump(
        artifact,
        MODEL_DIR / f"phishvn_{safe_name}.joblib"
    )


summary = {
    "dataset": "PhishVN Gold + Silver",
    "training_rows": int(len(train_df)),
    "validation_rows": int(len(val_df)),
    "feature_count": int(len(feature_columns)),
    "selection_metric": "PR-AUC",
    "models": results,
}

summary_path = REPORT_DIR / "phishvn_model_comparison.json"

with open(summary_path, "w", encoding="utf-8") as file:
    json.dump(summary, file, indent=4)


print("\nMODEL COMPARISON COMPLETE")
print("\nResults ranked by validation PR-AUC:")
print(results_df.to_string(index=False))

print(f"\nCSV report: {results_path}")
print(f"JSON report: {summary_path}")
print("Candidate models saved in the models folder.")
print("\nReminder: validation results only. Test set was not used.")
