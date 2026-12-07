from pathlib import Path
import json
import time

import joblib
import numpy as np
import pandas as pd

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
    classification_report,
)


ROOT = Path(__file__).resolve().parents[1]

MODEL_PATH = ROOT / "models" / "phishvn_logistic_sigmoid_calibrated.joblib"
TEST_PATH = ROOT / "data" / "processed" / "phishvn_gold_silver" / "test.csv"
REPORT_DIR = ROOT / "reports"

PHISHING_THRESHOLD = 0.80
SAFE_THRESHOLD = 0.20


def main():
    REPORT_DIR.mkdir(parents=True, exist_ok=True)

    print("=" * 60)
    print("PHISHVN FINAL TEST EVALUATION")
    print("=" * 60)

    print("\nLoading selected calibrated model...")
    model_artifact = joblib.load(MODEL_PATH)

    model = model_artifact["model"]
    feature_columns = model_artifact["feature_columns"]

    print("Model loaded successfully.")
    print(f"Feature count: {len(feature_columns)}")

    print("\nLoading untouched test dataset...")
    test_df = pd.read_csv(TEST_PATH)

    X_test = test_df[feature_columns]
    y_test = test_df["label"].astype(int)

    print(f"Test rows: {len(test_df)}")
    print(f"Benign: {(y_test == 0).sum()}")
    print(f"Phishing: {(y_test == 1).sum()}")

    print("\nGenerating predictions...")
    start_time = time.time()

    probabilities = model.predict_proba(X_test)[:, 1]
    predictions = (probabilities >= PHISHING_THRESHOLD).astype(int)

    elapsed = time.time() - start_time

    print(f"Prediction completed in {elapsed:.4f} seconds.")

    print("\nCalculating classification metrics...")

    accuracy = accuracy_score(y_test, predictions)
    precision = precision_score(
        y_test, predictions, zero_division=0
    )
    recall = recall_score(
        y_test, predictions, zero_division=0
    )
    f1 = f1_score(
        y_test, predictions, zero_division=0
    )

    roc_auc = roc_auc_score(y_test, probabilities)
    pr_auc = average_precision_score(y_test, probabilities)
    brier = brier_score_loss(y_test, probabilities)

    clipped_probabilities = np.clip(
        probabilities, 1e-15, 1 - 1e-15
    )
    final_log_loss = log_loss(
        y_test, clipped_probabilities
    )

    matrix = confusion_matrix(
        y_test, predictions, labels=[0, 1]
    )

    tn, fp, fn, tp = matrix.ravel()

    print("\nApplying abstention policy...")

    verdicts = []

    for probability in probabilities:
        if probability >= PHISHING_THRESHOLD:
            verdicts.append("phishing")
        elif probability <= SAFE_THRESHOLD:
            verdicts.append("safe")
        else:
            verdicts.append("cannot_determine")

    verdicts = np.array(verdicts)

    decided_mask = verdicts != "cannot_determine"
    decided_count = int(decided_mask.sum())
    abstained_count = int((~decided_mask).sum())

    coverage = decided_count / len(test_df)

    if decided_count > 0:
        selective_accuracy = accuracy_score(
            y_test[decided_mask],
            predictions[decided_mask],
        )
    else:
        selective_accuracy = None

    phishing_coverage = int(
        ((y_test == 1) & decided_mask).sum()
    )

    results = {
        "dataset": "PhishVN v3.1.1 Gold+Silver",
        "evaluation_split": "official_test",
        "test_samples": int(len(test_df)),
        "benign_samples": int((y_test == 0).sum()),
        "phishing_samples": int((y_test == 1).sum()),
        "model": "Sigmoid-calibrated Logistic Regression",
        "classification_threshold": PHISHING_THRESHOLD,
        "safe_threshold": SAFE_THRESHOLD,
        "phishing_threshold": PHISHING_THRESHOLD,
        "accuracy": float(accuracy),
        "phishing_precision": float(precision),
        "phishing_recall": float(recall),
        "phishing_f1": float(f1),
        "roc_auc": float(roc_auc),
        "pr_auc_average_precision": float(pr_auc),
        "brier_score": float(brier),
        "log_loss": float(final_log_loss),
        "confusion_matrix": {
            "true_negative": int(tn),
            "false_positive": int(fp),
            "false_negative": int(fn),
            "true_positive": int(tp),
        },
        "abstention": {
            "decided_samples": decided_count,
            "abstained_samples": abstained_count,
            "coverage": float(coverage),
            "selective_accuracy": (
                float(selective_accuracy)
                if selective_accuracy is not None
                else None
            ),
            "phishing_samples_covered": phishing_coverage,
        },
        "prediction_time_seconds": float(elapsed),
    }

    prediction_output = test_df.copy()
    prediction_output["phishing_probability"] = probabilities
    prediction_output["predicted_label"] = predictions
    prediction_output["system_verdict"] = verdicts

    prediction_path = (
        REPORT_DIR / "phishvn_final_test_predictions.csv"
    )
    prediction_output.to_csv(
        prediction_path, index=False
    )

    json_path = (
        REPORT_DIR / "phishvn_final_test_metrics.json"
    )
    with open(json_path, "w", encoding="utf-8") as file:
        json.dump(results, file, indent=4)

    report_text = classification_report(
        y_test,
        predictions,
        target_names=["Benign", "Phishing"],
        zero_division=0,
    )

    report_path = (
        REPORT_DIR / "phishvn_final_test_report.txt"
    )

    with open(report_path, "w", encoding="utf-8") as file:
        file.write("PHISHVN FINAL TEST EVALUATION\n\n")
        file.write(json.dumps(results, indent=4))
        file.write("\n\nCLASSIFICATION REPORT\n")
        file.write(report_text)

    print("\n" + "=" * 60)
    print("FINAL TEST RESULTS")
    print("=" * 60)

    print(f"Accuracy:          {accuracy:.4f}")
    print(f"Phishing Precision: {precision:.4f}")
    print(f"Phishing Recall:    {recall:.4f}")
    print(f"Phishing F1:        {f1:.4f}")
    print(f"ROC-AUC:            {roc_auc:.4f}")
    print(f"PR-AUC:             {pr_auc:.4f}")
    print(f"Brier Score:        {brier:.4f}")
    print(f"Log Loss:           {final_log_loss:.4f}")

    print("\nConfusion Matrix:")
    print(f"TN: {tn} | FP: {fp}")
    print(f"FN: {fn} | TP: {tp}")

    print("\nAbstention Results:")
    print(f"Coverage: {coverage:.2%}")
    print(f"Abstained: {abstained_count}")
    print(f"Selective Accuracy: {selective_accuracy}")

    print("\nReports saved:")
    print(json_path)
    print(prediction_path)
    print(report_path)

    print("\nEvaluation completed.")


if __name__ == "__main__":
    main()