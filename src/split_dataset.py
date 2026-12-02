
from pathlib import Path
import pandas as pd
import tldextract
from sklearn.model_selection import GroupShuffleSplit

input_file = Path("data/processed/phishguard_url_dataset.csv")
output_dir = Path("data/processed")

df = pd.read_csv(input_file)

# Extract registered domain from each URL
extractor = tldextract.TLDExtract(suffix_list_urls=None)

def get_registered_domain(url):
    result = extractor(url)
    if result.domain and result.suffix:
        return f"{result.domain}.{result.suffix}"
    return result.domain or "unknown"

print("Extracting registered domains...")
df["registered_domain"] = df["URL"].apply(get_registered_domain)

# Remove records where a usable domain could not be extracted
df = df[df["registered_domain"] != "unknown"].copy()

# Split groups by registered domain, keeping domains exclusive
splitter = GroupShuffleSplit(
    n_splits=1,
    test_size=0.20,
    random_state=42
)

train_idx, test_idx = next(
    splitter.split(df, df["label"], groups=df["registered_domain"])
)

train_df = df.iloc[train_idx].copy()
test_df = df.iloc[test_idx].copy()

# Verify no domain leakage
overlap = set(train_df["registered_domain"]) & set(test_df["registered_domain"])

assert len(overlap) == 0, "Domain leakage detected!"

# Save only URL and label
train_df[["URL", "label"]].to_csv(
    output_dir / "train.csv", index=False
)
test_df[["URL", "label"]].to_csv(
    output_dir / "test.csv", index=False
)

print("\nSplit complete.")
print("Training rows:", len(train_df))
print("Testing rows:", len(test_df))
print("Training domains:", train_df["registered_domain"].nunique())
print("Testing domains:", test_df["registered_domain"].nunique())
print("Domain overlap:", len(overlap))

print("\nTraining label counts:")
print(train_df["label"].value_counts().sort_index())

print("\nTesting label counts:")
print(test_df["label"].value_counts().sort_index())
