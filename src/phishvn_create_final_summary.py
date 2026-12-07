from pathlib import Path
import json
from datetime import date


ROOT = Path(__file__).resolve().parents[1]

METRICS_PATH = (
    ROOT / "reports" / "phishvn_final_test_metrics.json"
)

OUTPUT_PATH = (
    ROOT / "reports" / "PHISHVN_FINAL_EXPERIMENT_SUMMARY.md"
)


def main():
    if not METRICS_PATH.exists():
        print("ERROR: Final test metrics file not found.")
        print(METRICS_PATH)
        return

    with open(METRICS_PATH, "r", encoding="utf-8") as file:
        metrics = json.load(file)

    confusion = metrics["confusion_matrix"]
    abstention = metrics["abstention"]

    today = date.today().isoformat()

    summary = f"""# PhishVN Final Experiment Summary

**Evaluation date:** {today}

## 1. Dataset

- Dataset: {metrics["dataset"]}
- Evaluation split: Official held-out test split
- Test samples: {metrics["test_samples"]}
- Benign samples: {metrics["benign_samples"]}
- Phishing samples: {metrics["phishing_samples"]}

## 2. Model

- Model: {metrics["model"]}
- Number of input features: 20
- Classification threshold: {metrics["classification_threshold"]}
- Safe threshold: {metrics["safe_threshold"]}
- Phishing threshold: {metrics["phishing_threshold"]}

The model and thresholds were selected before evaluating the
held-out test split. The test results were not used for
model or threshold tuning.

## 3. Final Test Metrics

| Metric | Result |
|---|---:|
| Accuracy | {metrics["accuracy"]:.4f} |
| Phishing Precision | {metrics["phishing_precision"]:.4f} |
| Phishing Recall | {metrics["phishing_recall"]:.4f} |
| Phishing F1-score | {metrics["phishing_f1"]:.4f} |
| ROC-AUC | {metrics["roc_auc"]:.4f} |
| PR-AUC | {metrics["pr_auc_average_precision"]:.4f} |
| Brier Score | {metrics["brier_score"]:.4f} |
| Log Loss | {metrics["log_loss"]:.4f} |

## 4. Confusion Matrix

| | Predicted Benign | Predicted Phishing |
|---|---:|---:|
| Actual Benign | {confusion["true_negative"]} | {confusion["false_positive"]} |
| Actual Phishing | {confusion["false_negative"]} | {confusion["true_positive"]} |

## 5. Abstention Results

- Decided samples: {abstention["decided_samples"]}
- Abstained samples: {abstention["abstained_samples"]}
- Coverage: {abstention["coverage"]:.2%}
- Selective accuracy: {abstention["selective_accuracy"]:.4f}
- Phishing samples receiving a definite verdict: {abstention["phishing_samples_covered"]}

The abstention policy used a predefined safe threshold of
0.20 and phishing threshold of 0.80. These thresholds should
not be described as optimal or production-ready.

## 6. Interpretation

The model achieved ROC-AUC of {metrics["roc_auc"]:.4f} and
PR-AUC of {metrics["pr_auc_average_precision"]:.4f}, indicating
useful ranking performance on this dataset.

However, phishing recall at the selected classification
threshold was only {metrics["phishing_recall"]:.2%}. The model
therefore missed a substantial proportion of phishing samples
under this conservative operating point.

Accuracy alone is not sufficient to assess phishing detection
because the test set contains more benign samples than phishing
samples.

## 7. Limitations

1. PhishVN is a URL-based dataset and does not evaluate SMS,
   email, QR-code, or multimodal evidence fusion.
2. The dataset is Vietnamese-oriented and does not establish
   generalization to Indian phishing campaigns.
3. The test results apply to this dataset and experimental
   protocol, not directly to real-world deployment.
4. The conservative threshold provides high precision but
   substantially limits phishing recall.
5. Further external and temporal validation is required before
   deployment claims can be made.

## 8. Reproducibility Artifacts

- Metrics: `phishvn_final_test_metrics.json`
- Predictions: `phishvn_final_test_predictions.csv`
- Classification report: `phishvn_final_test_report.txt`

## 9. Research Conclusion

The PhishVN experiment establishes a reproducible URL-based
baseline for the PhishGuard-India research project. The results
show that ranking performance can be useful while the selected
decision threshold still produces inadequate phishing recall.

This experiment should be treated as a preliminary URL-only
benchmark. It does not constitute the final evaluation of the
complete PhishGuard-India framework.
"""

    with open(OUTPUT_PATH, "w", encoding="utf-8") as file:
        file.write(summary)

    print("Final experiment summary created:")
    print(OUTPUT_PATH)


if __name__ == "__main__":
    main()