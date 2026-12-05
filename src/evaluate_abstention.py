
from pathlib import Path
import joblib
import pandas as pd
import numpy as np
import tldextract

from sklearn.model_selection import GroupShuffleSplit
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

REPORT_DIR.mkdir(parents=True, exist_ok=True)

print("Loading calibrated model...")
artifact = joblib.load(
    MODEL_DIR / "url_baseline_calibrated.joblib"
)

model = artifact["model"]
vectorizer = artifact["vectorizer"]

print("Loading training data...")
train_df = pd.read_csv(DATA_DIR / "train.csv")

X_train = train_df["URL"].astype(str)
y_train = train_df["label"].astype(int)

extractor = tldextract.TLDExtract(suffix_list_urls=None)

def get_registered_domain(url):
    result = extractor(url)
    if result.domain and result.suffix:
        return f"{result.domain}.{result.suffix}"
    return result.domain or "unknown"

print("Extracting validation domains...")
groups = X_train.apply(get_registered_domain)

splitter = GroupShuffleSplit(
    n_splits=1,
    test_size=0.20,
    random_state=44,
)

_, validation_idx = next(
    splitter.split(X_train, y_train, groups=groups)
)

X_val = X_train.iloc[validation_idx]
y_val = y_train.iloc[validation_idx].to_numpy()

print("Validation rows:", len(X_val))

print("Generating validation probabilities...")
X_val_features = vectorizer.transform(X_val)

val_probabilities = model.predict_proba(
    X_val_features
)[:, 1]

# Candidate thresholds are selected using validation data only.
# A prediction is accepted only when confidence is outside
# the abstention interval.
candidate_thresholds = [
    (0.10, 0.90),
    (0.15, 0.85),
    (0.20, 0.80),
    (0.25, 0.75),
    (0.30, 0.70),
]

validation_results = []

for lower, upper in candidate_thresholds:
    accepted = (
        (val_probabilities <= lower)
        | (val_probabilities >= upper)
    )

    accepted_predictions = (
        val_probabilities[accepted] >= 0.50
    ).astype(int)

    accepted_labels = y_val[accepted]

    coverage = float(accepted.mean())
    abstention_rate = 1.0 - coverage

    if accepted.sum() > 0:
        accepted_accuracy = accuracy_score(
            accepted_labels,
            accepted_predictions,
        )
        accepted_error_rate = 1.0 - accepted_accuracy
    else:
        accepted_accuracy = np.nan
        accepted_error_rate = np.nan

    validation_results.append({
        "lower_threshold": lower,
        "upper_threshold": upper,
        "coverage": coverage,
        "abstention_rate": abstention_rate,
        "accepted_accuracy": accepted_accuracy,
        "accepted_error_rate": accepted_error_rate,
        "accepted_count": int(accepted.sum()),
    })

validation_df = pd.DataFrame(validation_results)

print("\n===== VALIDATION THRESHOLD RESULTS =====")
print(validation_df.to_string(index=False))

# Select threshold pair with the lowest validation error
# while maintaining at least 80% coverage.
eligible = validation_df[
    validation_df["coverage"] >= 0.80
]

if eligible.empty:
    selected = validation_df.sort_values(
        "coverage", ascending=False
    ).iloc[0]
else:
    selected = eligible.sort_values(
        "accepted_error_rate"
    ).iloc[0]

lower_threshold = float(selected["lower_threshold"])
upper_threshold = float(selected["upper_threshold"])

print("\nSelected thresholds:")
print("Lower:", lower_threshold)
print("Upper:", upper_threshold)

print("\nLoading untouched test set...")
test_df = pd.read_csv(DATA_DIR / "test.csv")

X_test = test_df["URL"].astype(str)
y_test = test_df["label"].astype(int).to_numpy()

print("Generating test probabilities...")
X_test_features = vectorizer.transform(X_test)

test_probabilities = model.predict_proba(
    X_test_features
)[:, 1]

test_accepted = (
    (test_probabilities <= lower_threshold)
    | (test_probabilities >= upper_threshold)
)

test_predictions = (
    test_probabilities[test_accepted] >= 0.50
).astype(int)

accepted_y = y_test[test_accepted]

coverage = float(test_accepted.mean())
abstention_rate = 1.0 - coverage

if test_accepted.sum() > 0:
    accepted_accuracy = accuracy_score(
        accepted_y,
        test_predictions,
    )
    accepted_error_rate = 1.0 - accepted_accuracy
    accepted_precision = precision_score(
        accepted_y,
        test_predictions,
        zero_division=0,
    )
    accepted_recall = recall_score(
        accepted_y,
        test_predictions,
        zero_division=0,
    )
    accepted_f1 = f1_score(
        accepted_y,
        test_predictions,
        zero_division=0,
    )
else:
    accepted_accuracy = np.nan
    accepted_error_rate = np.nan
    accepted_precision = np.nan
    accepted_recall = np.nan
    accepted_f1 = np.nan

print("\n===== FINAL TEST ABSTENTION RESULTS =====")
print("Test records:", len(y_test))
print("Accepted records:", int(test_accepted.sum()))
print("Abstained records:", int((~test_accepted).sum()))
print("Coverage:", round(coverage, 4))
print("Abstention rate:", round(abstention_rate, 4))
print("Accuracy among accepted:", round(accepted_accuracy, 4))
print("Error rate among accepted:", round(accepted_error_rate, 4))
print("Accepted phishing precision:", round(accepted_precision, 4))
print("Accepted phishing recall:", round(accepted_recall, 4))
print("Accepted phishing F1:", round(accepted_f1, 4))

# Save aggregate results only, never raw URLs.
test_report = pd.DataFrame([{
    "lower_threshold": lower_threshold,
    "upper_threshold": upper_threshold,
    "test_rows": len(y_test),
    "accepted_rows": int(test_accepted.sum()),
    "abstained_rows": int((~test_accepted).sum()),
    "coverage": coverage,
    "abstention_rate": abstention_rate,
    "accepted_accuracy": accepted_accuracy,
    "accepted_error_rate": accepted_error_rate,
    "accepted_precision": accepted_precision,
    "accepted_recall": accepted_recall,
    "accepted_f1": accepted_f1,
}])

test_report.to_csv(
    REPORT_DIR / "abstention_test_metrics.csv",
    index=False,
)

validation_df.to_csv(
    REPORT_DIR / "abstention_validation_thresholds.csv",
    index=False,
)

print("\nSaved test metrics:")
print("reports/abstention_test_metrics.csv")
print("Saved validation thresholds:")
print("reports/abstention_validation_thresholds.csv")
