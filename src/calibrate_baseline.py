
from pathlib import Path
import time
import joblib
import pandas as pd
import numpy as np

from sklearn.model_selection import GroupShuffleSplit
from sklearn.calibration import CalibratedClassifierCV
from sklearn.frozen import FrozenEstimator
from sklearn.metrics import (
    accuracy_score,
    precision_score,
    recall_score,
    f1_score,
    roc_auc_score,
    average_precision_score,
    brier_score_loss,
    log_loss,
    confusion_matrix,
)
from sklearn.feature_extraction.text import HashingVectorizer
from sklearn.linear_model import SGDClassifier
import tldextract

DATA_DIR = Path("data/processed")
MODEL_DIR = Path("models")
REPORT_DIR = Path("reports")

MODEL_DIR.mkdir(parents=True, exist_ok=True)
REPORT_DIR.mkdir(parents=True, exist_ok=True)

print("Loading original training data...")
train_df = pd.read_csv(DATA_DIR / "train.csv")

X = train_df["URL"].astype(str)
y = train_df["label"].astype(int)

# Registered-domain groups prevent the same domain from
# appearing in both model-fitting and calibration subsets.
extractor = tldextract.TLDExtract(suffix_list_urls=None)

def get_registered_domain(url):
    result = extractor(url)
    if result.domain and result.suffix:
        return f"{result.domain}.{result.suffix}"
    return result.domain or "unknown"

print("Extracting registered domains...")
groups = X.apply(get_registered_domain)

splitter = GroupShuffleSplit(
    n_splits=1,
    test_size=0.20,
    random_state=43,
)

fit_idx, calibration_idx = next(
    splitter.split(X, y, groups=groups)
)

X_fit = X.iloc[fit_idx]
y_fit = y.iloc[fit_idx]

X_cal = X.iloc[calibration_idx]
y_cal = y.iloc[calibration_idx]

fit_domains = set(groups.iloc[fit_idx])
cal_domains = set(groups.iloc[calibration_idx])

assert not (fit_domains & cal_domains), "Domain leakage!"

print("Model-fitting rows:", len(X_fit))
print("Calibration rows:", len(X_cal))
print("Domain overlap:", len(fit_domains & cal_domains))

vectorizer = HashingVectorizer(
    analyzer="char",
    ngram_range=(3, 5),
    n_features=2**18,
    alternate_sign=False,
    norm="l2",
    lowercase=True,
)

print("\nTransforming model-fitting data...")
X_fit_features = vectorizer.transform(X_fit)

print("Training base classifier...")
base_model = SGDClassifier(
    loss="log_loss",
    max_iter=10,
    tol=1e-3,
    class_weight="balanced",
    random_state=42,
)

start_time = time.time()
base_model.fit(X_fit_features, y_fit)
training_seconds = time.time() - start_time

print("Base model training seconds:", round(training_seconds, 2))

print("\nTransforming calibration data...")
X_cal_features = vectorizer.transform(X_cal)

# Prefit calibration: the base model is trained only on
# the fitting subset. Calibration uses the held-out subset.
calibrated_model = CalibratedClassifierCV(
    estimator=FrozenEstimator(base_model),
    method="sigmoid",
)

print("Fitting probability calibration...")
calibrated_model.fit(X_cal_features, y_cal)

print("\nLoading untouched test set...")
test_df = pd.read_csv(DATA_DIR / "test.csv")

X_test = test_df["URL"].astype(str)
y_test = test_df["label"].astype(int)

X_test_features = vectorizer.transform(X_test)

probabilities = calibrated_model.predict_proba(
    X_test_features
)[:, 1]

predictions = (probabilities >= 0.50).astype(int)

accuracy = accuracy_score(y_test, predictions)
precision = precision_score(y_test, predictions, zero_division=0)
recall = recall_score(y_test, predictions, zero_division=0)
f1 = f1_score(y_test, predictions, zero_division=0)
roc_auc = roc_auc_score(y_test, probabilities)
pr_auc = average_precision_score(y_test, probabilities)
brier = brier_score_loss(y_test, probabilities)
logloss = log_loss(y_test, probabilities)

tn, fp, fn, tp = confusion_matrix(
    y_test, predictions, labels=[0, 1]
).ravel()

print("\n===== CALIBRATED MODEL TEST RESULTS =====")
print("Accuracy:", round(accuracy, 4))
print("Phishing precision:", round(precision, 4))
print("Phishing recall:", round(recall, 4))
print("Phishing F1:", round(f1, 4))
print("ROC-AUC:", round(roc_auc, 4))
print("PR-AUC:", round(pr_auc, 4))
print("Brier score:", round(brier, 4))
print("Log loss:", round(logloss, 4))
print("Confusion matrix [[TN, FP], [FN, TP]]:")
print([[int(tn), int(fp)], [int(fn), int(tp)]])

artifact = {
    "model": calibrated_model,
    "vectorizer": vectorizer,
    "model_name": "URL Character N-gram SGD Baseline - Sigmoid Calibrated",
    "calibration_method": "sigmoid",
    "label_mapping": {
        0: "legitimate",
        1: "phishing",
    },
    "training_data": "PhiUSIIL original domain-grouped training split",
}

model_path = MODEL_DIR / "url_baseline_calibrated.joblib"
joblib.dump(artifact, model_path)

metrics = {
    "model": artifact["model_name"],
    "accuracy": accuracy,
    "phishing_precision": precision,
    "phishing_recall": recall,
    "phishing_f1": f1,
    "roc_auc": roc_auc,
    "pr_auc": pr_auc,
    "brier_score": brier,
    "log_loss": logloss,
    "true_negatives": int(tn),
    "false_positives": int(fp),
    "false_negatives": int(fn),
    "true_positives": int(tp),
    "base_training_seconds": training_seconds,
}

pd.DataFrame([metrics]).to_csv(
    REPORT_DIR / "calibrated_baseline_metrics.csv",
    index=False,
)

print("\nSaved calibrated model:", model_path)
print("Saved metrics: reports/calibrated_baseline_metrics.csv")
