import pandas as pd
import matplotlib.pyplot as plt

# Load the threshold analysis results
data = pd.read_csv(
    "reports/phishvn_threshold_analysis.csv"
)

# Sort thresholds for a clean graph
data = data.sort_values("threshold")

# Create the graph
plt.figure(figsize=(12, 7))

plt.plot(
    data["threshold"],
    data["precision"],
    label="Precision"
)

plt.plot(
    data["threshold"],
    data["recall"],
    label="Recall"
)

plt.plot(
    data["threshold"],
    data["f1"],
    label="F1 Score"
)

# Mark the provisional high-recall threshold
plt.axvline(
    x=0.706319,
    linestyle="--",
    label="High-recall threshold: 0.7063"
)

# Mark the best F1 threshold
plt.axvline(
    x=0.925808,
    linestyle=":",
    label="Best F1 threshold: 0.9258"
)

plt.xlabel("Decision Threshold")
plt.ylabel("Metric Score")
plt.title("PhishVN Validation: Threshold Analysis")

plt.xlim(0, 1)
plt.ylim(0, 1)

plt.grid(True)
plt.legend()
plt.tight_layout()

# Save the graph
plt.savefig(
    "reports/phishvn_threshold_curve.png",
    dpi=300
)

print("Threshold graph saved:")
print("reports/phishvn_threshold_curve.png")

plt.show()