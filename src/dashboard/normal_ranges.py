"""Normal ranges for the dashboard's evidence lines ("140 source ports in one second (normal: 1–3)").

Writes src/dashboard/static/normal.json: the 5th and 95th percentiles of each evidence feature over the
BENIGN windows of the training split, edge view (the deployed view). Training split only, so the
yardstick never comes from the test data.

    python -m src.dashboard.normal_ranges
"""
import json

from src.engine.detector import EVIDENCE
from src.models.train import windows

OUT = "src/dashboard/static/normal.json"


def main():
    df = windows("roqedge")
    benign = df[(df["split"] == "train") & (df["label"] == "BENIGN")]
    q = benign[EVIDENCE].quantile([0.05, 0.95])
    out = {"source": f"5th-95th percentile of {len(benign):,} benign training windows, edge view",
           "ranges": {f: [round(float(q.at[0.05, f]), 3), round(float(q.at[0.95, f]), 3)] for f in EVIDENCE}}
    with open(OUT, "w", encoding="utf-8") as f:
        json.dump(out, f, indent=1)
    print(json.dumps(out, indent=1))


if __name__ == "__main__":
    main()
