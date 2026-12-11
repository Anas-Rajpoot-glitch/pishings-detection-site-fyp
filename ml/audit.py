"""Compare frozen winners on matching held-out records and time local inference."""
import argparse
import csv
import json
import platform
import time
from pathlib import Path

import numpy as np
from threadpoolctl import threadpool_limits

from .data import DEFAULT_DATA, ROOT, load_benchmark
from .engine import FIELDS, load_release, predict


def audit(release, dataset, sample_size):
    bundle = load_release(release)
    metrics = json.loads((release / "metrics.json").read_text(encoding="utf-8"))
    with (release / "heldout_predictions.csv").open(encoding="utf-8") as f:
        samples = list(csv.DictReader(f))
    if not samples:
        raise ValueError("This release has no final test predictions.")
    labels = np.array([int(r["label"]) for r in samples])
    correctness = {}
    for arm in ("url_only", "combined"):
        scores = np.array([float(r[arm]) for r in samples])
        correctness[arm] = (scores >= metrics["selected"][arm]["threshold"]) == labels
    a, b = correctness["url_only"], correctness["combined"]
    changed = {}
    for value, label in [(1, "phishing"), (0, "legitimate")]:
        current = labels == value
        changed[label] = {"corrected_by_combined": int(np.sum(current & ~a & b)),
                          "new_error_in_combined": int(np.sum(current & a & ~b))}
    frozen_ids = set(np.random.default_rng(714).choice([r["record_id"] for r in samples],
                                                        size=min(sample_size, len(samples)), replace=False))
    records, _ = load_benchmark(dataset)
    selected = []
    for r in records:
        if r["record_id"] in frozen_ids:
            selected.append({**{k: v if np.isfinite(v) else None for k, v in zip(FIELDS, r["values"])},
                             "_url_buckets":r.get("tokens",[])})
    if len(selected) != len(frozen_ids):
        raise ValueError("The supplied dataset does not reproduce the frozen test IDs.")
    timing = {}
    with threadpool_limits(limits=1):
        for arm in correctness:
            predict(bundle, selected[0], arm=arm)
            elapsed = []
            for row in selected:
                start = time.perf_counter_ns()
                predict(bundle, row, arm=arm)
                elapsed.append((time.perf_counter_ns() - start) / 1_000_000)
            timing[arm] = {"n": len(elapsed), "median_ms": round(float(np.median(elapsed)), 4),
                           "p95_ms": round(float(np.quantile(elapsed, .95)), 4),
                           "max_ms": round(max(elapsed), 4)}
    return {"eligible_paired_records": len(samples), "both_correct": int(np.sum(a & b)),
            "both_wrong": int(np.sum(~a & ~b)), "disagreements_by_class": changed,
            "inference_time": timing, "computer": {"os": platform.platform(), "python": platform.python_version()},
            "timing_scope": "Single-thread warmed inference on identical archived feature rows. "
                            "Excludes network retrieval, evidence extraction, UI, explanation and queue delays. "
                            "Use the separate full-service latency results for the three-second requirement."}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--release", type=Path, default=ROOT / "models" / "initial")
    parser.add_argument("--csv", type=Path, default=DEFAULT_DATA)
    parser.add_argument("--sample-size", type=int, default=100)
    args = parser.parse_args()
    if args.sample_size < 1:
        parser.error("Sample size must be positive.")
    result = audit(args.release, args.csv, args.sample_size)
    (args.release / "paired-audit.json").write_text(json.dumps(result, indent=2), encoding="utf-8")
    print(json.dumps(result, indent=2))
