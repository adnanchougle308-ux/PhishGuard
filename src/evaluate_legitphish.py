from pathlib import Path

import joblib
import pandas as pd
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

import tldextract


# Paths
EXTERNAL_PATH = Path(
    r"data\raw\legitphish_external\LegitPhish Dataset\url_features_extracted1.csv"
)
TRAIN_PATH = Path("data/processed/train.csv")
TEST_PATH = Path("data/processed/test.csv")
MODEL_PATH = Path("models/url_baseline.joblib")
REPORT_PATH = Path("reports/legitphish_domain_disjoint_metrics.csv")

# Load the original external dataset
external = pd.read_csv(EXTERNAL_PATH, low_memory=False)

# Remove missing labels/URLs and exact duplicate URLs
external = external.dropna(subset=["URL", "ClassLabel"])
external = external.drop_duplicates(subset=["URL"]).copy()

# Source mapping:
# ClassLabel 0 = phishing
# ClassLabel 1 = legitimate
# Project mapping:
# label 0 = legitimate
# label 1 = phishing
external["label"] = external["ClassLabel"].map(
    {0: 1, 1: 0}
).astype(int)

# Registered-domain extraction
extractor = tldextract.TLDExtract(suffix_list_urls=None)


def registered_domain(url):
    result = extractor(str(url))
    if result.domain and result.suffix:
        return f"{result.domain}.{result.suffix}".lower()
    return None


external["registered_domain"] = external["URL"].map(
    registered_domain
)

# Build blocked domains from BOTH original project splits
train_df = pd.read_csv(TRAIN_PATH)
test_df = pd.read_csv(TEST_PATH)

blocked_domains = set(
    pd.concat([train_df["URL"], test_df["URL"]])
    .map(registered_domain)
    .dropna()
)

# Keep only domains not present in either PhiUSIIL split
external = external[
    ~external["registered_domain"].isin(blocked_domains)
].copy()

print("Domain-disjoint candidate rows:", len(external))
print("Candidate registered domains:",
      external["registered_domain"].nunique())
print("Legitimate rows:", int((external["label"] == 0).sum()))
print("Phishing rows:", int((external["label"] == 1).sum()))

# Load saved model and vectorizer. Do not train.
artifact = joblib.load(MODEL_PATH)
model = artifact["model"]
vectorizer = artifact["vectorizer"]

X = external["URL"].astype(str)
y_true = external["label"].astype(int)

X_features = vectorizer.transform(X)

predictions = model.predict(X_features)
probabilities = model.predict_proba(X_features)[:, 1]

accuracy = accuracy_score(y_true, predictions)
precision = precision_score(y_true, predictions, zero_division=0)
recall = recall_score(y_true, predictions, zero_division=0)
f1 = f1_score(y_true, predictions, zero_division=0)

tn, fp, fn, tp = confusion_matrix(
    y_true, predictions, labels=[0, 1]
).ravel()

# AUC metrics require both classes to be present
roc_auc = roc_auc_score(y_true, probabilities)
pr_auc = average_precision_score(y_true, probabilities)

print("\n===== LEGITPHISH DOMAIN-DISJOINT STRESS TEST =====")
print("Accuracy:", round(accuracy, 4))
print("Phishing precision:", round(precision, 4))
print("Phishing recall:", round(recall, 4))
print("Phishing F1:", round(f1, 4))
print("ROC-AUC:", round(roc_auc, 4))
print("Average precision:", round(pr_auc, 4))
print("Confusion matrix [ [TN, FP], [FN, TP] ]:")
print([[int(tn), int(fp)], [int(fn), int(tp)]])

print("\nClassification report:")
print(
    classification_report(
        y_true,
        predictions,
        labels=[0, 1],
        target_names=["Legitimate", "Phishing"],
        zero_division=0,
    )
)

# Save aggregate metrics only. Do not export raw URLs.
metrics = {
    "dataset": "LegitPhish",
    "evaluation": "domain-disjoint supplementary stress test",
    "candidate_rows": len(external),
    "candidate_domains": external["registered_domain"].nunique(),
    "legitimate_support": int((y_true == 0).sum()),
    "phishing_support": int((y_true == 1).sum()),
    "accuracy": accuracy,
    "phishing_precision": precision,
    "phishing_recall": recall,
    "phishing_f1": f1,
    "roc_auc": roc_auc,
    "average_precision": pr_auc,
    "tn": int(tn),
    "fp": int(fp),
    "fn": int(fn),
    "tp": int(tp),
}

pd.DataFrame([metrics]).to_csv(REPORT_PATH, index=False)
print("\nSaved aggregate metrics:", REPORT_PATH)