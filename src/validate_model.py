from pathlib import Path
import joblib
import pandas as pd
from sklearn.metrics import accuracy_score, classification_report

ROOT = Path(__file__).resolve().parent.parent

MODEL_PATH = ROOT / "models" / "url_baseline.joblib"
TEST_PATH = ROOT / "data" / "processed" / "test.csv"

print("Loading saved model...")
artifact = joblib.load(MODEL_PATH)

model = artifact["model"]
vectorizer = artifact["vectorizer"]

print("Loading test dataset...")
test_df = pd.read_csv(TEST_PATH)

X_test = test_df["URL"].astype(str)
y_test = test_df["label"].astype(int)

print("Generating predictions...")
X_features = vectorizer.transform(X_test)
predictions = model.predict(X_features)

accuracy = accuracy_score(y_test, predictions)

print("\n========== SAVED MODEL VALIDATION ==========")
print(f"Test samples: {len(test_df):,}")
print(f"Accuracy: {accuracy:.4f} ({accuracy * 100:.2f}%)")

print("\nClassification Report:")
print(
    classification_report(
        y_test,
        predictions,
        target_names=["Legitimate", "Phishing"],
        digits=4,
    )
)

print("Saved model loaded and evaluated successfully.")