
from pathlib import Path
import joblib
import pandas as pd
import numpy as np
import matplotlib.pyplot as plt

from sklearn.metrics import brier_score_loss, log_loss

DATA_DIR = Path("data/processed")
MODEL_DIR = Path("models")
REPORT_DIR = Path("reports")
FIGURE_DIR = REPORT_DIR / "figures"

FIGURE_DIR.mkdir(parents=True, exist_ok=True)

print("Loading calibrated model...")
artifact = joblib.load(
    MODEL_DIR / "url_baseline_calibrated.joblib"
)

model = artifact["model"]
vectorizer = artifact["vectorizer"]

print("Loading untouched test data...")
test_df = pd.read_csv(DATA_DIR / "test.csv")

X_test = test_df["URL"].astype(str)
y_test = test_df["label"].astype(int).to_numpy()

print("Transforming test URLs...")
X_test_features = vectorizer.transform(X_test)

print("Calculating calibrated probabilities...")
probabilities = model.predict_proba(X_test_features)[:, 1]

# Ten equal-width probability bins
bin_edges = np.linspace(0.0, 1.0, 11)

rows = []
ece = 0.0

for i in range(10):
    lower = bin_edges[i]
    upper = bin_edges[i + 1]

    if i == 9:
        mask = (probabilities >= lower) & (probabilities <= upper)
    else:
        mask = (probabilities >= lower) & (probabilities < upper)

    count = int(mask.sum())

    if count == 0:
        continue

    mean_confidence = float(probabilities[mask].mean())
    fraction_phishing = float(y_test[mask].mean())

    ece += (count / len(y_test)) * abs(
        mean_confidence - fraction_phishing
    )

    rows.append({
        "bin_lower": lower,
        "bin_upper": upper,
        "count": count,
        "mean_confidence": mean_confidence,
        "observed_phishing_rate": fraction_phishing,
    })

bins_df = pd.DataFrame(rows)

bins_path = REPORT_DIR / "calibration_bins.csv"
bins_df.to_csv(bins_path, index=False)

brier = brier_score_loss(y_test, probabilities)
logloss = log_loss(y_test, probabilities)

print("\n===== CALIBRATION DIAGNOSTICS =====")
print("Test rows:", len(y_test))
print("Brier score:", round(brier, 6))
print("Log loss:", round(logloss, 6))
print("Expected Calibration Error (10 bins):", round(ece, 6))

print("\nCalibration bin summary:")
print(bins_df.to_string(index=False))

# Reliability diagram
plt.figure(figsize=(7, 7))

plt.plot(
    [0, 1],
    [0, 1],
    linestyle="--",
    label="Perfect calibration",
)

plt.plot(
    bins_df["mean_confidence"],
    bins_df["observed_phishing_rate"],
    marker="o",
    label="Calibrated model",
)

plt.xlabel("Mean predicted phishing probability")
plt.ylabel("Observed phishing fraction")
plt.title("PhishGuard URL Model Reliability Diagram")
plt.legend()
plt.grid(True, alpha=0.3)
plt.tight_layout()

figure_path = FIGURE_DIR / "calibration_reliability.png"
plt.savefig(figure_path, dpi=300)
plt.close()

print("\nSaved calibration bins:", bins_path)
print("Saved reliability diagram:", figure_path)
