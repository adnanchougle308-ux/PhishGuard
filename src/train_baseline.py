
from pathlib import Path
import time
import joblib
import pandas as pd

from sklearn.feature_extraction.text import HashingVectorizer
from sklearn.linear_model import SGDClassifier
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

DATA_DIR = Path("data/processed")
MODEL_DIR = Path("models")
REPORT_DIR = Path("reports")

MODEL_DIR.mkdir(parents=True, exist_ok=True)
REPORT_DIR.mkdir(parents=True, exist_ok=True)

print("Loading train and test data...")
train_df = pd.read_csv(DATA_DIR / "train.csv")
test_df = pd.read_csv(DATA_DIR / "test.csv")

X_train = train_df["URL"].astype(str)
y_train = train_df["label"].astype(int)

X_test = test_df["URL"].astype(str)
y_test = test_df["label"].astype(int)

print("Training records:", len(X_train))
print("Testing records:", len(X_test))

# URL-only character n-gram features
vectorizer = HashingVectorizer(
    analyzer="char",
    ngram_range=(3, 5),
    n_features=2**18,
    alternate_sign=False,
    norm="l2",
    lowercase=True,
)

print("\nTransforming URLs...")
X_train_features = vectorizer.transform(X_train)
X_test_features = vectorizer.transform(X_test)

print("Training baseline classifier...")
model = SGDClassifier(
    loss="log_loss",
    max_iter=10,
    tol=1e-3,
    class_weight="balanced",
    random_state=42,
)

start_time = time.time()
model.fit(X_train_features, y_train)
training_seconds = time.time() - start_time

print("Training completed in", round(training_seconds, 2), "seconds")

# Label 1 means phishing in PhishGuard
predictions = model.predict(X_test_features)
probabilities = model.predict_proba(X_test_features)[:, 1]

accuracy = accuracy_score(y_test, predictions)
precision = precision_score(y_test, predictions, zero_division=0)
recall = recall_score(y_test, predictions, zero_division=0)
f1 = f1_score(y_test, predictions, zero_division=0)
roc_auc = roc_auc_score(y_test, probabilities)
pr_auc = average_precision_score(y_test, probabilities)

tn, fp, fn, tp = confusion_matrix(
    y_test, predictions, labels=[0, 1]
).ravel()

false_positive_rate = fp / (fp + tn) if (fp + tn) else 0.0

print("\n===== PHISHGUARD URL BASELINE RESULTS =====")
print("Accuracy:", round(accuracy, 4))
print("Phishing precision:", round(precision, 4))
print("Phishing recall:", round(recall, 4))
print("Phishing F1:", round(f1, 4))
print("ROC-AUC:", round(roc_auc, 4))
print("PR-AUC:", round(pr_auc, 4))
print("False positive rate:", round(false_positive_rate, 4))
print("Training time (seconds):", round(training_seconds, 2))

print("\nConfusion matrix [ [TN, FP], [FN, TP] ]:")
print([[int(tn), int(fp)], [int(fn), int(tp)]])

print("\nClassification report:")
print(classification_report(
    y_test,
    predictions,
    target_names=["Legitimate", "Phishing"],
    zero_division=0,
))

# Save model and vectorizer together
artifact = {
    "model": model,
    "vectorizer": vectorizer,
    "model_name": "URL Character N-gram SGD Baseline",
    "label_mapping": {
        0: "legitimate",
        1: "phishing",
    },
    "training_data": "PhiUSIIL UCI URL-only domain-grouped split",
}

model_path = MODEL_DIR / "url_baseline.joblib"
joblib.dump(artifact, model_path)

# Save machine-readable metrics
metrics = {
    "model": "URL Character N-gram SGD Baseline",
    "accuracy": accuracy,
    "phishing_precision": precision,
    "phishing_recall": recall,
    "phishing_f1": f1,
    "roc_auc": roc_auc,
    "pr_auc": pr_auc,
    "false_positive_rate": false_positive_rate,
    "true_negatives": int(tn),
    "false_positives": int(fp),
    "false_negatives": int(fn),
    "true_positives": int(tp),
    "training_seconds": training_seconds,
}

pd.DataFrame([metrics]).to_csv(
    REPORT_DIR / "baseline_metrics.csv",
    index=False,
)

print("\nSaved model:", model_path)
print("Saved metrics: reports/baseline_metrics.csv")
