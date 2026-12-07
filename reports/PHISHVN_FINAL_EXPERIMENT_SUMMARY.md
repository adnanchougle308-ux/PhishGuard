# PhishVN Final Experiment Summary

**Evaluation date:** 2026-12-06

## 1. Dataset

- Dataset: PhishVN v3.1.1 Gold+Silver
- Evaluation split: Official held-out test split
- Test samples: 4332
- Benign samples: 3845
- Phishing samples: 487

## 2. Model

- Model: Sigmoid-calibrated Logistic Regression
- Number of input features: 20
- Classification threshold: 0.8
- Safe threshold: 0.2
- Phishing threshold: 0.8

The model and thresholds were selected before evaluating the
held-out test split. The test results were not used for
model or threshold tuning.

## 3. Final Test Metrics

| Metric | Result |
|---|---:|
| Accuracy | 0.8920 |
| Phishing Precision | 0.8065 |
| Phishing Recall | 0.0513 |
| Phishing F1-score | 0.0965 |
| ROC-AUC | 0.9101 |
| PR-AUC | 0.5832 |
| Brier Score | 0.0674 |
| Log Loss | 0.2265 |

## 4. Confusion Matrix

| | Predicted Benign | Predicted Phishing |
|---|---:|---:|
| Actual Benign | 3839 | 6 |
| Actual Phishing | 462 | 25 |

## 5. Abstention Results

- Decided samples: 3639
- Abstained samples: 693
- Coverage: 84.00%
- Selective accuracy: 0.9596
- Phishing samples receiving a definite verdict: 166

The abstention policy used a predefined safe threshold of
0.20 and phishing threshold of 0.80. These thresholds should
not be described as optimal or production-ready.

## 6. Interpretation

The model achieved ROC-AUC of 0.9101 and
PR-AUC of 0.5832, indicating
useful ranking performance on this dataset.

However, phishing recall at the selected classification
threshold was only 5.13%. The model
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
