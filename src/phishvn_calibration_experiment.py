
import json
from pathlib import Path

import joblib
import numpy as np
import pandas as pd

from sklearn.calibration import CalibratedClassifierCV
from sklearn.metrics import (
    brier_score_loss,
    log_loss,
    roc_auc_score,
    average_precision_score,
)
from sklearn.linear_model import LogisticRegression
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import StandardScaler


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


base_model = Pipeline([
    ("scaler", StandardScaler()),
    ("classifier", LogisticRegression(
        max_iter=2000,
        class_weight="balanced",
        random_state=42
    ))
])

print("\nTraining base Logistic Regression...")
base_model.fit(X_train, y_train)


print("Fitting sigmoid calibration...")
sigmoid_model = CalibratedClassifierCV(
    estimator=base_model,
    method="sigmoid",
    cv=3
)
sigmoid_model.fit(X_train, y_train)


print("Fitting isotonic calibration...")
isotonic_model = CalibratedClassifierCV(
    estimator=base_model,
    method="isotonic",
    cv=3
)
isotonic_model.fit(X_train, y_train)


models = {
    "Uncalibrated Logistic Regression": base_model,
    "Sigmoid Calibration": sigmoid_model,
    "Isotonic Calibration": isotonic_model,
}


results = []
prediction_data = val_df[["url", "label"]].copy()

print("\nEvaluating probability quality on validation data...")

for model_name, model in models.items():

    probabilities = model.predict_proba(X_val)[:, 1]

    probabilities = np.clip(
        probabilities,
        1e-15,
        1 - 1e-15
    )

    result = {
        "model": model_name,
        "brier_score": brier_score_loss(
            y_val, probabilities
        ),
        "log_loss": log_loss(
            y_val, probabilities, labels=[0, 1]
        ),
        "roc_auc": roc_auc_score(
            y_val, probabilities
        ),
        "pr_auc": average_precision_score(
            y_val, probabilities
        ),
        "mean_predicted_probability": float(
            np.mean(probabilities)
        ),
        "actual_phishing_rate": float(
            np.mean(y_val)
        ),
    }

    results.append(result)

    column_name = (
        model_name.lower()
        .replace(" ", "_")
        .replace("-", "_")
    )

    prediction_data[column_name] = probabilities

    print(f"\n{model_name}")
    print(f"  Brier score: {result['brier_score']:.6f}")
    print(f"  Log loss: {result['log_loss']:.6f}")
    print(f"  ROC-AUC: {result['roc_auc']:.4f}")
    print(f"  PR-AUC: {result['pr_auc']:.4f}")


results_df = pd.DataFrame(results)

results_path = REPORT_DIR / "phishvn_calibration_comparison.csv"
results_df.to_csv(results_path, index=False)

predictions_path = REPORT_DIR / "phishvn_calibration_predictions.csv"
prediction_data.to_csv(predictions_path, index=False)


print("\nSaving calibrated candidate models...")

joblib.dump(
    {
        "model": sigmoid_model,
        "feature_columns": feature_columns,
        "labels": ["benign", "phishing"],
        "calibration": "sigmoid",
        "dataset": "PhishVN Gold + Silver",
    },
    MODEL_DIR / "phishvn_logistic_sigmoid_calibrated.joblib"
)

joblib.dump(
    {
        "model": isotonic_model,
        "feature_columns": feature_columns,
        "labels": ["benign", "phishing"],
        "calibration": "isotonic",
        "dataset": "PhishVN Gold + Silver",
    },
    MODEL_DIR / "phishvn_logistic_isotonic_calibrated.joblib"
)


summary = {
    "dataset": "PhishVN Gold + Silver",
    "training_rows": int(len(train_df)),
    "validation_rows": int(len(val_df)),
    "feature_count": int(len(feature_columns)),
    "test_set_used": False,
    "results": results,
}

summary_path = REPORT_DIR / "phishvn_calibration_comparison.json"

with open(summary_path, "w", encoding="utf-8") as file:
    json.dump(summary, file, indent=4)


print("\nCALIBRATION EXPERIMENT COMPLETE")
print(f"Comparison CSV: {results_path}")
print(f"Prediction CSV: {predictions_path}")
print(f"Summary JSON: {summary_path}")
print("Calibrated models saved in the models folder.")
print("\nReminder: validation results only. Test set was not used.")

