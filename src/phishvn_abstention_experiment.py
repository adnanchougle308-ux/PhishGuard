
import json
from pathlib import Path

import joblib
import numpy as np
import pandas as pd

from sklearn.metrics import (
    accuracy_score,
    precision_score,
    recall_score,
    f1_score,
)


ROOT = Path(__file__).resolve().parents[1]

DATA_DIR = ROOT / "data" / "processed" / "phishvn_gold_silver"
MODEL_DIR = ROOT / "models"
REPORT_DIR = ROOT / "reports"

REPORT_DIR.mkdir(exist_ok=True)


print("Loading validation dataset...")

val_df = pd.read_csv(DATA_DIR / "val.csv")

print("Loading sigmoid-calibrated model...")

model_path = (
    MODEL_DIR / "phishvn_logistic_sigmoid_calibrated.joblib"
)

bundle = joblib.load(model_path)

model = bundle["model"]
feature_columns = bundle["feature_columns"]

X_val = val_df[feature_columns]
y_true = val_df["label"].astype(int).to_numpy()

print("Generating calibrated phishing probabilities...")

probabilities = model.predict_proba(X_val)[:, 1]


# Each policy uses:
# lower threshold = safe verdict
# upper threshold = phishing verdict
# between thresholds = abstain

policies = [
    (0.10, 0.90),
    (0.20, 0.80),
    (0.30, 0.70),
    (0.40, 0.60),
]


results = []
prediction_output = val_df[["url", "label"]].copy()

prediction_output["phishing_probability"] = probabilities

print("\nTesting abstention policies...\n")

for lower_threshold, upper_threshold in policies:

    verdicts = np.full(
        len(probabilities),
        "Cannot determine",
        dtype=object
    )

    verdicts[probabilities <= lower_threshold] = "Safe"

    verdicts[probabilities >= upper_threshold] = "Phishing"

    decided_mask = verdicts != "Cannot determine"

    decided_count = int(np.sum(decided_mask))
    abstained_count = int(np.sum(~decided_mask))

    coverage = decided_count / len(y_true)
    abstention_rate = abstained_count / len(y_true)

    if decided_count > 0:

        y_decided = y_true[decided_mask]

        predicted_decided = (
            verdicts[decided_mask] == "Phishing"
        ).astype(int)

        selective_accuracy = accuracy_score(
            y_decided,
            predicted_decided
        )

        phishing_precision = precision_score(
            y_decided,
            predicted_decided,
            zero_division=0
        )

        phishing_recall = recall_score(
            y_decided,
            predicted_decided,
            zero_division=0
        )

        phishing_f1 = f1_score(
            y_decided,
            predicted_decided,
            zero_division=0
        )

    else:
        selective_accuracy = 0.0
        phishing_precision = 0.0
        phishing_recall = 0.0
        phishing_f1 = 0.0

    # Class-specific coverage
    benign_mask = y_true == 0
    phishing_mask = y_true == 1

    benign_coverage = float(
        np.mean(decided_mask[benign_mask])
    )

    phishing_coverage = float(
        np.mean(decided_mask[phishing_mask])
    )

    result = {
        "safe_threshold": lower_threshold,
        "phishing_threshold": upper_threshold,
        "total_validation": len(y_true),
        "decided_count": decided_count,
        "abstained_count": abstained_count,
        "coverage": coverage,
        "abstention_rate": abstention_rate,
        "selective_accuracy": selective_accuracy,
        "phishing_precision": phishing_precision,
        "phishing_recall_on_decided": phishing_recall,
        "phishing_f1_on_decided": phishing_f1,
        "benign_coverage": benign_coverage,
        "phishing_coverage": phishing_coverage,
    }

    results.append(result)

    policy_name = (
        f"safe_{lower_threshold:.2f}_"
        f"phishing_{upper_threshold:.2f}"
    )

    prediction_output[policy_name] = verdicts

    print(
        f"Policy: Safe <= {lower_threshold:.2f}, "
        f"Phishing >= {upper_threshold:.2f}\n"
        f"  Decided: {decided_count}/{len(y_true)}\n"
        f"  Abstained: {abstained_count}\n"
        f"  Coverage: {coverage:.2%}\n"
        f"  Selective accuracy: {selective_accuracy:.4f}\n"
        f"  Phishing precision: {phishing_precision:.4f}\n"
        f"  Phishing recall among decided: "
        f"{phishing_recall:.4f}\n"
        f"  Benign coverage: {benign_coverage:.2%}\n"
        f"  Phishing coverage: {phishing_coverage:.2%}\n"
    )


results_df = pd.DataFrame(results)

results_path = (
    REPORT_DIR / "phishvn_abstention_comparison.csv"
)

results_df.to_csv(results_path, index=False)


predictions_path = (
    REPORT_DIR / "phishvn_abstention_predictions.csv"
)

prediction_output.to_csv(
    predictions_path,
    index=False
)


summary = {
    "dataset": "PhishVN Gold + Silver",
    "split": "validation",
    "calibration": "sigmoid",
    "test_set_used": False,
    "policies": results,
}

summary_path = (
    REPORT_DIR / "phishvn_abstention_summary.json"
)

with open(summary_path, "w", encoding="utf-8") as file:
    json.dump(summary, file, indent=4)


print("\nABSTENTION EXPERIMENT COMPLETE")
print(f"Comparison CSV: {results_path}")
print(f"Predictions CSV: {predictions_path}")
print(f"Summary JSON: {summary_path}")
print("\nValidation only. Test set was not used.")
