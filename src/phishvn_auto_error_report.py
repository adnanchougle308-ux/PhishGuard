
import json
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
from sklearn.metrics import confusion_matrix, classification_report


ROOT = Path(__file__).resolve().parents[1]

DATA_PATH = ROOT / "data" / "processed" / "phishvn_gold_silver" / "val.csv"
MODEL_PATH = ROOT / "models" / "phishvn_logistic_baseline.joblib"
THRESHOLD_PATH = ROOT / "reports" / "phishvn_threshold_summary.json"

REPORT_DIR = ROOT / "reports"
REPORT_DIR.mkdir(exist_ok=True)


def find_threshold(data):
    """Find the selected threshold in the saved summary."""
    if isinstance(data, dict):
        for key, value in data.items():
            if "threshold" in key.lower() and isinstance(value, (int, float)):
                return float(value)

        for value in data.values():
            result = find_threshold(value)
            if result is not None:
                return result

    elif isinstance(data, list):
        for item in data:
            result = find_threshold(item)
            if result is not None:
                return result

    return None


print("Loading validation dataset...")
df = pd.read_csv(DATA_PATH)

print("Loading trained model...")
bundle = joblib.load(MODEL_PATH)

model = bundle["model"]
feature_columns = bundle["feature_columns"]

print("Loading exact threshold...")
with open(THRESHOLD_PATH, "r", encoding="utf-8") as file:
    threshold_data = json.load(file)

threshold = find_threshold(threshold_data)

if threshold is None:
    raise ValueError(
        "Could not find threshold in threshold summary JSON."
    )

print(f"Selected threshold: {threshold:.15f}")

X = df[feature_columns]
y_true = df["label"].astype(int).to_numpy()

print("Generating validation predictions...")
probabilities = model.predict_proba(X)[:, 1]
y_pred = (probabilities >= threshold).astype(int)

df["phishing_probability"] = probabilities
df["predicted_label"] = y_pred

df["prediction_result"] = np.where(
    (y_true == 1) & (y_pred == 1), "True Positive",
    np.where(
        (y_true == 0) & (y_pred == 0), "True Negative",
        np.where(
            (y_true == 0) & (y_pred == 1), "False Positive",
            "False Negative"
        )
    )
)

print("Saving prediction files...")
df[df["prediction_result"] == "False Positive"].to_csv(
    REPORT_DIR / "phishvn_corrected_false_positives.csv",
    index=False
)

df[df["prediction_result"] == "False Negative"].to_csv(
    REPORT_DIR / "phishvn_corrected_false_negatives.csv",
    index=False
)

df.to_csv(
    REPORT_DIR / "phishvn_validation_predictions.csv",
    index=False
)

print("Calculating confusion matrix...")
tn, fp, fn, tp = confusion_matrix(
    y_true, y_pred, labels=[0, 1]
).ravel()

print("Comparing feature averages...")
feature_data = df[feature_columns].copy()
feature_data["prediction_result"] = df["prediction_result"]

groups = [
    "True Negative",
    "False Positive",
    "False Negative",
    "True Positive"
]

means = feature_data.groupby("prediction_result")[feature_columns].mean()
means = means.reindex(groups)

means.to_csv(
    REPORT_DIR / "phishvn_error_feature_comparison.csv"
)

print("Creating readable error report...")
report_path = REPORT_DIR / "phishvn_automated_error_report.txt"

with open(report_path, "w", encoding="utf-8") as report:
    report.write("PHISHVN AUTOMATED VALIDATION ERROR REPORT\n")
    report.write("=" * 50 + "\n\n")

    report.write(f"Validation rows: {len(df)}\n")
    report.write(f"Threshold: {threshold:.15f}\n\n")

    report.write("CONFUSION MATRIX COUNTS\n")
    report.write(f"True Negatives: {tn}\n")
    report.write(f"False Positives: {fp}\n")
    report.write(f"False Negatives: {fn}\n")
    report.write(f"True Positives: {tp}\n\n")

    report.write("CLASSIFICATION REPORT\n")
    report.write(
        classification_report(
            y_true,
            y_pred,
            labels=[0, 1],
            target_names=["Benign", "Phishing"],
            zero_division=0
        )
    )

    report.write("\n\nTOP 15 FALSE POSITIVES\n")
    false_positives = df[
        df["prediction_result"] == "False Positive"
    ].sort_values("phishing_probability", ascending=False)

    for _, row in false_positives.head(15).iterrows():
        report.write(
            f"URL: {row['url']}\n"
            f"Phishing score: {row['phishing_probability']:.8f}\n\n"
        )

    report.write("\nTOP 15 FALSE NEGATIVES\n")
    false_negatives = df[
        df["prediction_result"] == "False Negative"
    ].sort_values("phishing_probability", ascending=True)

    for _, row in false_negatives.head(15).iterrows():
        report.write(
            f"URL: {row['url']}\n"
            f"Phishing score: {row['phishing_probability']:.8f}\n\n"
        )

    report.write("\nFEATURE AVERAGES BY PREDICTION GROUP\n")
    report.write(means.to_string())

print("\nAUTOMATED ANALYSIS COMPLETE")
print(f"True Negatives: {tn}")
print(f"False Positives: {fp}")
print(f"False Negatives: {fn}")
print(f"True Positives: {tp}")
print(f"\nReport saved to: {report_path}")
print("All outputs are saved in the reports folder.")
