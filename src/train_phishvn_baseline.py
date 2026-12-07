
from pathlib import Path
import time
import json
import joblib
import numpy as np
import pandas as pd

from sklearn.pipeline import Pipeline
from sklearn.preprocessing import StandardScaler
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (
    accuracy_score,
    precision_score,
    recall_score,
    f1_score,
    roc_auc_score,
    average_precision_score,
    confusion_matrix,
    classification_report,
)

DATA_DIR = Path("data/processed/phishvn_gold_silver")
MODEL_DIR = Path("models")
REPORT_DIR = Path("reports")

MODEL_DIR.mkdir(parents=True, exist_ok=True)
REPORT_DIR.mkdir(parents=True, exist_ok=True)

# Load official train and validation splits.
print("Loading PhishVN Gold + Silver splits...")

train_df = pd.read_csv(DATA_DIR / "train.csv")
val_df = pd.read_csv(DATA_DIR / "val.csv")

# Identify the engineered numerical features.
excluded_columns = {"url", "label", "tier", "split"}
feature_columns = [
    column for column in train_df.columns
    if column not in excluded_columns
]

X_train = train_df[feature_columns].astype(float)
y_train = train_df["label"].astype(int)

X_val = val_df[feature_columns].astype(float)
y_val = val_df["label"].astype(int)

print("Training rows:", len(train_df))
print("Validation rows:", len(val_df))
print("Feature count:", len(feature_columns))
print("Features:", feature_columns)

# Standardize numerical features and train logistic regression.
# StandardScaler is fitted only on training data.
pipeline = Pipeline([
    ("scaler", StandardScaler()),
    ("classifier", LogisticRegression(
        max_iter=2000,
        class_weight="balanced",
        random_state=42,
    )),
])

print("\nTraining Logistic Regression baseline...")
start_time = time.time()

pipeline.fit(X_train, y_train)

training_seconds = time.time() - start_time
print("Training completed in", round(training_seconds, 2), "seconds")

# Evaluate on validation only.
predictions = pipeline.predict(X_val)
probabilities = pipeline.predict_proba(X_val)[:, 1]

accuracy = accuracy_score(y_val, predictions)
precision = precision_score(y_val, predictions, zero_division=0)
recall = recall_score(y_val, predictions, zero_division=0)
f1 = f1_score(y_val, predictions, zero_division=0)

# ROC-AUC and PR-AUC require both classes in the evaluation split.
roc_auc = roc_auc_score(y_val, probabilities)
pr_auc = average_precision_score(y_val, probabilities)

tn, fp, fn, tp = confusion_matrix(
    y_val, predictions, labels=[0, 1]
).ravel()

false_positive_rate = fp / (fp + tn) if (fp + tn) else 0.0

print("\n===== PHISHVN BASELINE VALIDATION RESULTS =====")
print("Accuracy:", round(accuracy, 4))
print("Phishing precision:", round(precision, 4))
print("Phishing recall:", round(recall, 4))
print("Phishing F1:", round(f1, 4))
print("ROC-AUC:", round(roc_auc, 4))
print("PR-AUC:", round(pr_auc, 4))
print("False positive rate:", round(false_positive_rate, 4))
print("Training time (seconds):", round(training_seconds, 2))

print("\nConfusion matrix [[TN, FP], [FN, TP]]:")
print([[int(tn), int(fp)], [int(fn), int(tp)]])

print("\nClassification report:")
print(classification_report(
    y_val,
    predictions,
    labels=[0, 1],
    target_names=["Benign", "Phishing"],
    zero_division=0,
))

# Save model with its feature order and metadata.
artifact = {
    "model": pipeline,
    "model_name": "PhishVN Engineered Feature Logistic Regression",
    "feature_columns": feature_columns,
    "label_mapping": {
        0: "benign",
        1: "phishing",
    },
    "dataset": "PhishVN v3.1.1 Gold + Silver",
    "evaluation_split": "validation",
}

model_path = MODEL_DIR / "phishvn_logistic_baseline.joblib"
joblib.dump(artifact, model_path)

# Save validation metrics as JSON.
metrics = {
    "model": artifact["model_name"],
    "dataset": artifact["dataset"],
    "evaluation_split": "validation",
    "training_rows": int(len(train_df)),
    "validation_rows": int(len(val_df)),
    "feature_count": int(len(feature_columns)),
    "accuracy": float(accuracy),
    "phishing_precision": float(precision),
    "phishing_recall": float(recall),
    "phishing_f1": float(f1),
    "roc_auc": float(roc_auc),
    "pr_auc": float(pr_auc),
    "false_positive_rate": float(false_positive_rate),
    "true_negatives": int(tn),
    "false_positives": int(fp),
    "false_negatives": int(fn),
    "true_positives": int(tp),
    "training_seconds": float(training_seconds),
    "validation_phishing_count": int((y_val == 1).sum()),
    "note": "Validation contains only 24 phishing samples; metrics are preliminary.",
}

metrics_path = REPORT_DIR / "phishvn_logistic_validation.json"

with open(metrics_path, "w", encoding="utf-8") as file:
    json.dump(metrics, file, indent=4)

print("\nSaved model:", model_path)
print("Saved validation metrics:", metrics_path)
print("\nThe test split was not used.")
