import pandas as pd
import joblib

from sklearn.metrics import confusion_matrix

# Load the same model and validation data
artifact = joblib.load(
    "models/phishvn_logistic_baseline.joblib"
)

model = artifact["model"]
feature_columns = artifact["feature_columns"]

val = pd.read_csv(
    "data/processed/phishvn_gold_silver/val.csv"
)

X_val = val[feature_columns]
y_val = val["label"]

scores = model.predict_proba(X_val)[:, 1]

# Use the exact threshold saved in the summary
threshold = 0.7063189520958747

predictions = (scores >= threshold).astype(int)

tn, fp, fn, tp = confusion_matrix(
    y_val,
    predictions,
    labels=[0, 1]
).ravel()

print("\nEXACT THRESHOLD VERIFICATION")
print("---------------------------")
print("Threshold:", repr(threshold))
print("True positives:", tp)
print("False positives:", fp)
print("False negatives:", fn)
print("True negatives:", tn)

# Compare with the threshold analysis CSV
threshold_report = pd.read_csv(
    "reports/phishvn_threshold_analysis.csv"
)

nearest_row = threshold_report.iloc[
    (threshold_report["threshold"] - threshold)
    .abs()
    .argsort()[:1]
]

print("\nMatching threshold report row:")
print(nearest_row.to_string(index=False))

# Display scores very close to the threshold
near_threshold = val.copy()
near_threshold["phishing_score"] = scores

near_threshold = near_threshold[
    (near_threshold["phishing_score"] > threshold - 0.00001)
    & (near_threshold["phishing_score"] < threshold + 0.00001)
]

print("\nExamples very close to threshold:")
print(near_threshold[
    ["url", "label", "phishing_score"]
].to_string(index=False))