
from pathlib import Path
import joblib
import pandas as pd
import numpy as np
import matplotlib.pyplot as plt

from sklearn.metrics import (
    accuracy_score,
    precision_score,
    recall_score,
    f1_score,
    confusion_matrix,
)

DATA_DIR = Path("data/processed")
MODEL_DIR = Path("models")
REPORT_DIR = Path("reports")
FIGURE_DIR = REPORT_DIR / "figures"

REPORT_DIR.mkdir(parents=True, exist_ok=True)
FIGURE_DIR.mkdir(parents=True, exist_ok=True)

print("Loading calibrated model...")
artifact = joblib.load(
    MODEL_DIR / "url_baseline_calibrated.joblib"
)

model = artifact["model"]
vectorizer = artifact["vectorizer"]

print("Loading untouched test set...")
test_df = pd.read_csv(DATA_DIR / "test.csv")

X_test = test_df["URL"].astype(str)
y_test = test_df["label"].astype(int).to_numpy()

print("Generating test probabilities...")
X_test_features = vectorizer.transform(X_test)

probabilities = model.predict_proba(
    X_test_features
)[:, 1]

# Confidence is the probability assigned to the predicted class.
predictions = (probabilities >= 0.50).astype(int)

confidence = np.maximum(
    probabilities,
    1.0 - probabilities,
)

correct = (predictions == y_test)

# Evaluate a range of confidence thresholds.
thresholds = np.linspace(0.50, 0.999, 100)

results = []

for threshold in thresholds:
    accepted = confidence >= threshold

    coverage = float(accepted.mean())

    if accepted.sum() == 0:
        accepted_error = np.nan
        accepted_accuracy = np.nan
    else:
        accepted_error = float(
            1.0 - accuracy_score(
                y_test[accepted],
                predictions[accepted],
            )
        )

        accepted_accuracy = float(
            accuracy_score(
                y_test[accepted],
                predictions[accepted],
            )
        )

    results.append({
        "confidence_threshold": threshold,
        "coverage": coverage,
        "abstention_rate": 1.0 - coverage,
        "accepted_count": int(accepted.sum()),
        "accepted_accuracy": accepted_accuracy,
        "selective_risk": accepted_error,
    })

risk_df = pd.DataFrame(results)

print("\n===== RISK-COVERAGE SUMMARY =====")
print(
    risk_df.iloc[
        [0, 24, 49, 74, 99]
    ].to_string(index=False)
)

# Class-wise accepted performance at the existing threshold.
# This threshold was selected in the earlier experiment.
existing_lower = 0.10
existing_upper = 0.90

accepted_existing = (
    (probabilities <= existing_lower)
    | (probabilities >= existing_upper)
)

accepted_predictions = predictions[accepted_existing]
accepted_labels = y_test[accepted_existing]

class_results = []

for class_id, class_name in [
    (0, "legitimate"),
    (1, "phishing"),
]:
    class_mask = accepted_labels == class_id
    class_count = int(class_mask.sum())

    if class_count > 0:
        class_accuracy = float(
            accuracy_score(
                accepted_labels[class_mask],
                accepted_predictions[class_mask],
            )
        )
    else:
        class_accuracy = np.nan

    class_results.append({
        "class_id": class_id,
        "class_name": class_name,
        "accepted_count": class_count,
        "accepted_class_accuracy": class_accuracy,
    })

class_df = pd.DataFrame(class_results)

print("\n===== CLASS-WISE ACCEPTED RESULTS =====")
print(class_df.to_string(index=False))

print("\n===== EXISTING ABSTENTION THRESHOLD =====")
print("Accepted:", int(accepted_existing.sum()))
print("Abstained:", int((~accepted_existing).sum()))
print("Coverage:", round(float(accepted_existing.mean()), 4))

# Save aggregate results only. Do not export raw URLs.
risk_df.to_csv(
    REPORT_DIR / "risk_coverage_metrics.csv",
    index=False,
)

class_df.to_csv(
    REPORT_DIR / "abstention_classwise_metrics.csv",
    index=False,
)

# Plot selective risk against coverage.
plot_df = risk_df.dropna().sort_values("coverage")

plt.figure(figsize=(8, 5))
plt.plot(
    plot_df["coverage"],
    plot_df["selective_risk"],
    marker=".",
    markersize=3,
)

plt.xlabel("Coverage (fraction of predictions accepted)")
plt.ylabel("Selective Risk (error rate among accepted)")
plt.title("PhishGuard-India Risk-Coverage Curve")
plt.grid(True, alpha=0.3)
plt.tight_layout()

plot_path = FIGURE_DIR / "risk_coverage_curve.png"
plt.savefig(plot_path, dpi=300)
plt.close()

print("\nSaved:")
print("reports/risk_coverage_metrics.csv")
print("reports/abstention_classwise_metrics.csv")
print("reports/figures/risk_coverage_curve.png")
