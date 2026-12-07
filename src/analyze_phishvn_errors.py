import pandas as pd
import joblib

from sklearn.metrics import confusion_matrix

# Load the trained model
artifact = joblib.load(
    "models/phishvn_logistic_baseline.joblib"
)

model = artifact["model"]
feature_columns = artifact["feature_columns"]

# Load validation data only
val = pd.read_csv(
    "data/processed/phishvn_gold_silver/val.csv"
)

X_val = val[feature_columns]
y_val = val["label"]

# Get phishing probability scores
scores = model.predict_proba(X_val)[:, 1]

# Use our provisional high-recall threshold
threshold = 0.706319

predictions = (scores >= threshold).astype(int)

# Create detailed results
results = val.copy()

results["phishing_score"] = scores
results["predicted_label"] = predictions

# Identify prediction errors
false_positives = results[
    (results["label"] == 0)
    & (results["predicted_label"] == 1)
]

false_negatives = results[
    (results["label"] == 1)
    & (results["predicted_label"] == 0)
]

# Save false positives
false_positives.to_csv(
    "reports/phishvn_false_positives.csv",
    index=False
)

# Save false negatives
false_negatives.to_csv(
    "reports/phishvn_false_negatives.csv",
    index=False
)

# Save all validation predictions
results.to_csv(
    "reports/phishvn_validation_predictions.csv",
    index=False
)

# Display summary
tn, fp, fn, tp = confusion_matrix(
    y_val,
    predictions,
    labels=[0, 1]
).ravel()

print("\nPHISHVN ERROR ANALYSIS")
print("---------------------")
print("Threshold:", threshold)
print("False positives:", fp)
print("False negatives:", fn)
print("True positives:", tp)
print("True negatives:", tn)

print("\nSaved reports:")
print("reports/phishvn_false_positives.csv")
print("reports/phishvn_false_negatives.csv")
print("reports/phishvn_validation_predictions.csv")