import pandas as pd
import tldextract
from pathlib import Path

external_path = Path(
    r"data\raw\legitphish_external\LegitPhish Dataset\url_features_extracted1.csv"
)

external = pd.read_csv(external_path, low_memory=False)
external = external.dropna(subset=["URL", "ClassLabel"])
external = external.drop_duplicates(subset=["URL"])

def get_domain(url):
    try:
        ext = tldextract.extract(str(url), suffix_list_urls=None)
        if ext.domain and ext.suffix:
            return f"{ext.domain}.{ext.suffix}".lower()
    except Exception:
        pass
    return None

external_urls = set(external["URL"].astype(str))
external_domains = set(
    external["URL"].map(get_domain).dropna()
)

print("External unique URLs:", len(external_urls))
print("External unique registered domains:", len(external_domains))

for split in ["train", "test"]:
    path = Path(f"data/processed/{split}.csv")
    project = pd.read_csv(path)

    project_urls = set(project["URL"].astype(str))
    project_domains = set(
        project["URL"].map(get_domain).dropna()
    )

    print(f"\n{split.upper()} comparison")
    print("Exact URL overlap:", len(external_urls & project_urls))
    print("Registered-domain overlap:", len(external_domains & project_domains))