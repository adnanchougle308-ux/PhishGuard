from pathlib import Path
import pandas as pd

# --------------------------------------------------
# PhishVN v3.1.1 Gold + Silver dataset preparation
# --------------------------------------------------

INPUT_FILE = Path(
    "data/raw/PhishVN_v3.1.1_open/data/vn_compphish.csv"
)

OUTPUT_DIR = Path("data/processed/phishvn_gold_silver")

# Official dataset split must be preserved.
SPLITS = ["train", "val", "test"]

# Dataset documentation identifies is_https as a collection artifact.
# is_ip is constant zero in this dataset, so it has no predictive value.
EXCLUDED_FEATURES = ["is_https", "is_ip"]

# --------------------------------------------------
# 1. Load the documented feature table
# --------------------------------------------------

print("Loading PhishVN feature dataset...")

df = pd.read_csv(INPUT_FILE, low_memory=False)

initial_rows = len(df)

print("Original rows:", initial_rows)

# --------------------------------------------------
# 2. Keep the curated Gold + Silver tiers
# --------------------------------------------------

df = df[df["tier"].isin(["gold", "silver"])].copy()

print("Gold + Silver rows:", len(df))

# --------------------------------------------------
# 3. Select lexical features
# --------------------------------------------------

all_features = [
    "url_len",
    "dom_len",
    "is_ip",
    "tld_len",
    "subdom_cnt",
    "letter_cnt",
    "digit_cnt",
    "special_cnt",
    "eq_cnt",
    "qm_cnt",
    "amp_cnt",
    "dot_cnt",
    "dash_cnt",
    "under_cnt",
    "letter_ratio",
    "digit_ratio",
    "spec_ratio",
    "is_https",
    "slash_cnt",
    "entropy",
    "path_len",
    "query_len",
]

features = [
    feature
    for feature in all_features
    if feature not in EXCLUDED_FEATURES
]

# --------------------------------------------------
# 4. Validate labels and split assignments
# --------------------------------------------------

# Original PhishVN labels:
# 0 = benign
# 1 = phishing

if not set(df["label"].unique()).issubset({0, 1}):
    raise ValueError("Unexpected label values found.")

if not set(df["split"].unique()).issubset(set(SPLITS)):
    raise ValueError("Unexpected split values found.")

# --------------------------------------------------
# 5. Check missing and infinite feature values
# --------------------------------------------------

for feature in features:
    df[feature] = pd.to_numeric(df[feature], errors="coerce")

if df[features].isnull().any().any():
    raise ValueError("Missing or invalid feature values detected.")

import numpy as np

if not np.isfinite(df[features].to_numpy(dtype=float)).all():
    raise ValueError("Infinite or invalid feature values detected.")

# --------------------------------------------------
# 6. Prepare output columns
# --------------------------------------------------

output_columns = [
    "url",
    "label",
    "tier",
    "split",
] + features

df = df[output_columns].copy()

# --------------------------------------------------
# 7. Save separate official split files
# --------------------------------------------------

OUTPUT_DIR.mkdir(parents=True, exist_ok=True)

for split_name in SPLITS:
    split_df = df[df["split"] == split_name].copy()

    output_file = OUTPUT_DIR / f"{split_name}.csv"

    split_df.to_csv(output_file, index=False)

    print(f"\nSaved {split_name}: {len(split_df)} rows")
    print("Label distribution:")
    print(split_df["label"].value_counts().sort_index())
    print("File:", output_file)

# --------------------------------------------------
# 8. Save a preparation summary
# --------------------------------------------------




summary_file = OUTPUT_DIR / "preparation_summary.txt"

with open(summary_file, "w", encoding="utf-8") as file:
    file.write("PhishVN v3.1.1 Gold + Silver Preparation\n")
    file.write("========================================\n")
    file.write(f"Original dataset rows: {initial_rows}\n")
    file.write(f"Gold + Silver rows: {len(df)}\n")
    file.write(f"Features retained: {len(features)}\n")
    file.write(f"Excluded features: {EXCLUDED_FEATURES}\n")
    file.write("Label mapping: 0 = benign, 1 = phishing\n")
    file.write("Official splits preserved: train, val, test\n\n")

    for split_name in SPLITS:
        split_df = df[df["split"] == split_name]

        file.write(f"{split_name.upper()} rows: {len(split_df)}\n")
        file.write(
            f"Benign: {(split_df['label'] == 0).sum()}\n"
        )
        file.write(
            f"Phishing: {(split_df['label'] == 1).sum()}\n\n"
        )

print("\nPreparation completed successfully.")
print("Retained features:", len(features))
print("Excluded features:", EXCLUDED_FEATURES)
print("Output directory:", OUTPUT_DIR)