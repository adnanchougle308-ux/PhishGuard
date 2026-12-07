import pandas as pd
import joblib
import json

from sklearn.metrics import (
    precision_recall_curve,
    confusion_matrix,
    precision_score,
    recall_score,
    f1_score,
    accuracy_score
)

# Load the trained model
artifact = joblib.load("models/phishvn_logistic_baseline.joblib")
model = artifact["model"]
feature_columns = artifact["feature_columns"]

# Load validation data only
val = pd.read_csv("data/processed/phishvn_gold_silver/val.csv")

X_val = val[feature_columns]
y_val = val["label"]

# Get phishing probability scores
scores = model.predict_proba(X_val)[:, 1]

# Calculate threshold candidates
precision, recall, thresholds = precision_recall_curve(y_val, scores)

results = []

for i in range(len(thresholds)):
    threshold = thresholds[i]

    predictions = (scores >= threshold).astype(int)

    tn, fp, fn, tp = confusion_matrix(
        y_val, predictions, labels=[0, 1]
    ).ravel()

    results.append({
        "threshold": threshold,
        "accuracy": accuracy_score(y_val, predictions),
        "precision": precision_score(
            y_val, predictions, zero_division=0
        ),
        "recall": recall_score(
            y_val, predictions, zero_division=0
        ),
        "f1": f1_score(
            y_val, predictions, zero_division=0
        ),
        "false_positive_rate": fp / (fp + tn),
        "true_positives": tp,
        "false_positives": fp,
        "false_negatives": fn,
        "true_negatives": tn
    })

# Save threshold results
results_df = pd.DataFrame(results)
results_df.to_csv(
    "reports/phishvn_threshold_analysis.csv",
    index=False
)

# Find threshold with the highest F1 score
best_f1 = results_df.loc[results_df["f1"].idxmax()]

# Find a threshold with recall of at least 90%
high_recall = results_df[
    results_df["recall"] >= 0.90
]

if not high_recall.empty:
    best_high_recall = high_recall.sort_values(
        by=["precision", "false_positive_rate"],
        ascending=[False, True]
    ).iloc[0]
else:
    best_high_recall = None

summary = {
    "validation_rows": len(val),
    "positive_phishing_examples": int(y_val.sum()),
    "best_f1_threshold": float(best_f1["threshold"]),
    "best_f1": float(best_f1["f1"]),
    "best_f1_precision": float(best_f1["precision"]),
    "best_f1_recall": float(best_f1["recall"]),
    "best_f1_false_positive_rate": float(
        best_f1["false_positive_rate"]
    )
}

if best_high_recall is not None:
    summary["high_recall_threshold"] = float(
        best_high_recall["threshold"]
    )
    summary["high_recall_precision"] = float(
        best_high_recall["precision"]
    )
    summary["high_recall_recall"] = float(
        best_high_recall["recall"]
    )
    summary["high_recall_false_positive_rate"] = float(
        best_high_recall["false_positive_rate"]
    )

with open(
    "reports/phishvn_threshold_summary.json",
    "w"
) as file:
    json.dump(summary, file, indent=4)

print("\nTHRESHOLD ANALYSIS COMPLETE")
print("-------------------------")
print("Validation rows:", len(val))
print("Phishing examples:", int(y_val.sum()))

print("\nBest F1 threshold:")
print(best_f1.to_string())

if best_high_recall is not None:
    print("\nBest precision among thresholds with recall >= 90%:")
    print(best_high_recall.to_string())

print("\nSaved:")
print("reports/phishvn_threshold_analysis.csv")
print("reports/phishvn_threshold_summary.json")