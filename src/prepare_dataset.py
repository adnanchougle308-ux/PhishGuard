
from pathlib import Path
import pandas as pd

input_file = Path("data/raw/PhiUSIIL_Phishing_URL_Dataset.csv")
output_file = Path("data/processed/phishguard_url_dataset.csv")

print("Loading URL and label columns...")
df = pd.read_csv(input_file, usecols=["URL", "label"])

initial_rows = len(df)

# Remove rows with missing URL or label
df = df.dropna(subset=["URL", "label"])
df["URL"] = df["URL"].astype(str).str.strip()
df = df[df["URL"] != ""]

# UCI labels: 0 = phishing, 1 = legitimate
# PhishGuard labels: 0 = legitimate, 1 = phishing
df["label"] = df["label"].map({1: 0, 0: 1})

# Remove URLs that have conflicting labels
label_counts = df.groupby("URL")["label"].nunique()
conflicting_urls = label_counts[label_counts > 1].index
conflict_rows = df["URL"].isin(conflicting_urls).sum()
df = df[~df["URL"].isin(conflicting_urls)]

# Remove duplicate URL records
before_duplicates = len(df)
df = df.drop_duplicates(subset=["URL"], keep="first")
duplicates_removed = before_duplicates - len(df)

# Save only URL and standardized label
output_file.parent.mkdir(parents=True, exist_ok=True)
df.to_csv(output_file, index=False)

print("\nPreparation complete.")
print("Original rows:", initial_rows)
print("Conflicting-label rows removed:", conflict_rows)
print("Duplicate URLs removed:", duplicates_removed)
print("Final rows:", len(df))
print("\nPhishGuard label counts:")
print(df["label"].value_counts().sort_index())
print("\nSaved:", output_file)
