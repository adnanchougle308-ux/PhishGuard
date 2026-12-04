from pathlib import Path
import joblib
import pandas as pd
from sklearn.metrics import confusion_matrix

ROOT = Path(__file__).resolve().parent.parent

MODEL_PATH = ROOT / "models" / "url_baseline.joblib"
TEST_PATH = ROOT / "data" / "processed" / "test.csv"
OUTPUT_PATH = ROOT / "data" / "processed" / "false_negatives.csv"

print("Loading model and test data...")
artifact = joblib.load(MODEL_PATH)
model = artifact["model"]
vectorizer = artifact["vectorizer"]

df = pd.read_csv(TEST_PATH)
urls = df["URL"].astype(str)
y_true = df["label"].astype(int)

X = vectorizer.transform(urls)
y_pred = model.predict(X)

probabilities = model.predict_proba(X)
phishing_index = list(model.classes_).index(1)
phishing_probability = probabilities[:, phishing_index]

tn, fp, fn, tp = confusion_matrix(
    y_true, y_pred, labels=[0, 1]
).ravel()

print("\n========== ERROR ANALYSIS ==========")
print(f"True negatives:  {tn:,}")
print(f"False positives: {fp:,}")
print(f"False negatives: {fn:,}")
print(f"True positives:  {tp:,}")

# Analyze only phishing URLs that the model missed.
missed = df.loc[
    (y_true == 1) & (y_pred == 0)
].copy()

missed["phishing_probability"] = phishing_probability[
    (y_true == 1) & (y_pred == 0)
]

missed["url_length"] = missed["URL"].astype(str).str.len()
missed["digit_count"] = missed["URL"].astype(str).str.count(r"\d")
missed["dot_count"] = missed["URL"].astype(str).str.count(r"\.")
missed["hyphen_count"] = missed["URL"].astype(str).str.count("-")
missed["has_at_symbol"] = missed["URL"].astype(str).str.contains("@")
missed["has_ip_pattern"] = missed["URL"].astype(str).str.contains(
    r"(?:\d{1,3}\.){3}\d{1,3}", regex=True
)
missed["has_https"] = missed["URL"].astype(str).str.lower().str.startswith("https://")

print("\nCharacteristics of missed phishing URLs:")
print(f"Average URL length: {missed['url_length'].mean():.1f}")
print(f"Average digit count: {missed['digit_count'].mean():.1f}")
print(f"Average dot count: {missed['dot_count'].mean():.1f}")
print(f"Average hyphen count: {missed['hyphen_count'].mean():.1f}")
print(f"Contains @ symbol: {missed['has_at_symbol'].mean() * 100:.2f}%")
print(f"IP-pattern URLs: {missed['has_ip_pattern'].mean() * 100:.2f}%")
print(f"Uses HTTPS: {missed['has_https'].mean() * 100:.2f}%")

# Keep raw URLs in the ignored local processed-data directory.
missed.sort_values(
    "phishing_probability"
).to_csv(OUTPUT_PATH, index=False)

print(f"\nMissed samples saved locally to: {OUTPUT_PATH}")
print("Do not open or visit the URLs.")