from pathlib import Path
import hashlib
import json
from datetime import datetime


ROOT = Path(__file__).resolve().parents[1]

FILES_TO_RECORD = [
    "models/phishvn_logistic_sigmoid_calibrated.joblib",
    "reports/phishvn_final_test_metrics.json",
    "reports/phishvn_final_test_predictions.csv",
    "reports/phishvn_final_test_report.txt",
    "reports/PHISHVN_FINAL_EXPERIMENT_SUMMARY.md",
    "src/phishvn_final_test_evaluation.py",
]

OUTPUT_PATH = ROOT / "reports" / "phishvn_reproducibility_manifest.json"


def calculate_sha256(file_path):
    sha256 = hashlib.sha256()

    with open(file_path, "rb") as file:
        for chunk in iter(lambda: file.read(1024 * 1024), b""):
            sha256.update(chunk)

    return sha256.hexdigest()


def main():
    manifest = {
        "project": "PhishGuard-ML",
        "experiment": "PhishVN Gold+Silver URL baseline",
        "created_at": datetime.now().isoformat(timespec="seconds"),
        "artifacts": [],
    }

    for relative_path in FILES_TO_RECORD:
        file_path = ROOT / relative_path

        if not file_path.exists():
            print(f"WARNING: Missing file: {relative_path}")
            continue

        artifact = {
            "path": relative_path,
            "size_bytes": file_path.stat().st_size,
            "sha256": calculate_sha256(file_path),
        }

        manifest["artifacts"].append(artifact)
        print(f"Recorded: {relative_path}")

    OUTPUT_PATH.parent.mkdir(parents=True, exist_ok=True)

    with open(OUTPUT_PATH, "w", encoding="utf-8") as file:
        json.dump(manifest, file, indent=4)

    print("\nReproducibility manifest created:")
    print(OUTPUT_PATH)


if __name__ == "__main__":
    main()