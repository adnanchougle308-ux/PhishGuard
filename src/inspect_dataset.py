
from pathlib import Path
import pandas as pd

file_path = Path("data/raw/PhiUSIIL_Phishing_URL_Dataset.csv")

# Read only the header and a small sample first
sample = pd.read_csv(file_path, nrows=5)

print("Columns:")
print(sample.columns.tolist())

print("\nFirst 5 rows:")
print(sample.head().to_string())

# Read only the label column to count classes
labels = pd.read_csv(file_path, usecols=["label"])["label"]

print("\nDataset shape:")
print("Rows:", len(labels))

print("\nLabel distribution:")
print(labels.value_counts().sort_index())
