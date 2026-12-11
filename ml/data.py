"""Read reviewed observations, canonicalize records and reserve disjoint domain groups."""
import csv
from collections import Counter
from datetime import datetime
import hashlib
import json
import re
from pathlib import Path

import numpy as np
from sklearn.model_selection import GroupShuffleSplit

from .engine import BENCHMARK_FIELDS, FIELDS, LEGACY_URL_FIELDS, lexical, registered_domain, url_parts, vector


ROOT = Path(__file__).resolve().parents[1]
DEFAULT_DATA = ROOT / "data" / "benchmark" / "dataset_hannousse_mirror.csv"


def digest(text):
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def load_benchmark(path):
    records, conflicts, counts = {}, set(), Counter()
    with path.open(encoding="utf-8-sig", newline="") as handle:
        dialect = csv.Sniffer().sniff(handle.readline(), delimiters=",;\t")
        handle.seek(0)
        reader = csv.DictReader(handle, dialect=dialect)
        missing = (set(BENCHMARK_FIELDS) | {"url", "status"}) - set(reader.fieldnames or [])
        if missing:
            raise ValueError("Missing columns: " + ", ".join(sorted(missing)))
        for row in reader:
            counts["source_rows"] += 1
            label = {"legitimate": 0, "phishing": 1}[row["status"].strip().lower()]
            try:
                _, _, host, canonical = url_parts(row["url"])
                values = lexical(row["url"])
                group = registered_domain(host)
            except (ValueError, UnicodeError):
                counts["invalid_url_rows"] += 1
                continue
            if canonical in records:
                counts["duplicate_rows"] += 1
                if records[canonical]["label"] != label:
                    conflicts.add(canonical)
                continue
            values.update({key: row[key] for key in BENCHMARK_FIELDS})
            records[canonical] = dict(record_id=digest(canonical), group=group, label=label, tokens=values["_url_buckets"],
                                      values=vector(values), source="Hannousse-Yahiouche")
    for key in conflicts:
        del records[key]
    counts["conflicting_urls"] = len(conflicts)
    return [records[key] for key in sorted(records)], dict(counts)


def reserve(records):
    ids = np.arange(len(records))
    groups = np.array([row["group"] for row in records])
    development, test = next(GroupShuffleSplit(n_splits=1, test_size=0.15, random_state=42).split(ids, groups=groups))
    train, validation = next(GroupShuffleSplit(n_splits=1, test_size=0.15/0.85, random_state=43)
                             .split(development, groups=groups[development]))
    splits = {"train": list(development[train]), "validation": list(development[validation]), "test": list(test)}
    seen = set()
    for name, indices in splits.items():
        current = set(groups[indices])
        if seen.intersection(current) or len({records[i]["label"] for i in indices}) != 2:
            raise ValueError(f"Invalid class or domain membership in {name}.")
        seen.update(current)
    return splits


def add_reviews(path, records, splits):
    """Reviewed records augment training only. Existing benchmark and reserved domains stay fixed."""
    counts = Counter()
    if path is None:
        return dict(counts)
    blocked = {records[i]["group"] for s in ("validation", "test") for i in splits[s]}
    seen_ids = {r["record_id"] for r in records}
    candidates, contradictory = {}, set()
    def feature_key(row):
        values = [None if not np.isfinite(v) else float(v) for v in row["values"]]
        return digest(json.dumps([row["group"], values], separators=(",", ":")))
    seen_patterns = {feature_key(row) for row in records}
    reviews = json.loads(path.read_text(encoding="utf-8-sig"))
    if not isinstance(reviews, list):
        raise ValueError("Reviewed dataset must be a JSON array.")
    for row in reviews:
        counts["received"] += 1
        data = row.get("url_features", {})
        if row.get("label") not in (0, 1):
            raise ValueError("Reviewed labels must be 0 or 1.")
        if row.get("group_id"):
            group = row["group_id"]
            if not isinstance(group, str) or not re.fullmatch("[0-9a-f]{64}", group):
                raise ValueError("Invalid review domain fingerprint.")
        elif isinstance(row.get("group"), str) and row["group"]:
            group = digest(registered_domain(row["group"]))
        else:
            raise ValueError("Each review requires a registrable domain or its fingerprint.")
        if not row.get("observed_at"):
            raise ValueError("Each review requires an observation date.")
        datetime.fromisoformat(row["observed_at"].replace("Z", "+00:00"))
        if group in blocked:
            counts["reserved_domain"] += 1
            continue
        values = vector(data, FIELDS)
        if not np.isfinite(values[:len(LEGACY_URL_FIELDS)]).all():
            counts["missing_url_evidence"] += 1
            continue
        item = dict(group=group, values=values, label=int(row["label"]), source="administrator review", tokens=data.get("_url_buckets",[]),
                    observed_at=row["observed_at"])
        pattern = feature_key(item)
        record_id = row.get("record_id") or pattern
        if not isinstance(record_id, str) or not re.fullmatch("[0-9a-f]{64}", record_id):
            raise ValueError("Invalid reviewed-record fingerprint.")
        if record_id in seen_ids or pattern in seen_patterns:
            counts["already_represented"] += 1
            continue
        previous = candidates.get(record_id)
        if previous and previous["label"] != item["label"]:
            contradictory.add(record_id)
        candidates[record_id] = {**item, "record_id": record_id}
    for record_id, row in candidates.items():
        if record_id in contradictory:
            counts["conflicts_quarantined"] += 1
            continue
        splits["train"].append(len(records))
        records.append(row)
        counts["added_to_training"] += 1
    return dict(counts)
