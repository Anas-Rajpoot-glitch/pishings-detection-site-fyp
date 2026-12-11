"""Import source snapshots as inert data and evaluate a newer, domain-disjoint cohort."""
import argparse
import bz2
from collections import Counter, defaultdict
from datetime import datetime, timezone
import csv
import gzip
import hashlib
import io
import json
from pathlib import Path
from zipfile import ZipFile

import numpy as np
from sklearn.metrics import roc_auc_score
from ml.engine import SCHEMA_VERSION, lexical, load_release, predict, registered_domain, url_parts

HERE = Path(__file__).resolve().parent


def stamp(value):
    """Require a real observation time with a timezone; store one sortable form."""
    d = datetime.fromisoformat(value.replace("Z", "+00:00"))
    if d.tzinfo is None:
        raise ValueError("Dates require a timezone, for example 2026-01-15T09:00:00Z.")
    return d.astimezone(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


def digest(value):
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def lines(path):
    """Read provider TXT/CSV, optionally compressed; do not follow URLs in the records."""
    if path.suffix == ".zip":
        with ZipFile(path) as z:
            files = [n for n in z.namelist() if n.lower().endswith(".csv")]
            if len(files) != 1:
                raise ValueError("Choose an archive containing exactly one CSV.")
            with z.open(files[0]) as raw, io.TextIOWrapper(raw, encoding="utf-8-sig", newline="") as source:
                yield from source
        return
    opener = {".gz": gzip.open, ".bz2": bz2.open}.get(path.suffix, open)
    with opener(path, "rt", encoding="utf-8-sig", newline="") as source:
        yield from source


def make_record(url, label, observed, source, source_id, evidence_ref):
    _, _, host, key = url_parts(url)
    return dict(record_id=digest(key), group_id=digest(registered_domain(host)),
                observed_at=stamp(observed), source=source, source_id=source_id,
                label=label, evidence_ref=evidence_ref, url_features=lexical(url))


def import_snapshot(source, data, collected_at, reviews=None):
    collected_at = stamp(collected_at)
    blobhash = hashlib.sha256(data.read_bytes()).hexdigest()
    manifest = dict(source=source, snapshot_sha256=blobhash, collected_at=collected_at,
                    schema=SCHEMA_VERSION)
    counts = Counter()
    def observed():
        if source == "phishtank":
            for row in csv.DictReader(lines(data)):
                if row["verified"].lower() not in ("yes", "true", "1"):
                    counts["unverified"] += 1
                    continue
                yield (row["url"], 1, row["verification_time"], row["phish_id"], "provider/verified")
        elif source == "openphish":
            for i, line in enumerate(lines(data), 1):
                if line.strip():
                    yield (line.strip(), 1, collected_at, str(i), "provider/community-snapshot")
        elif source == "tranco":
            if reviews is None:
                raise ValueError("Provide independently reviewed exact URLs with --reviews.")
            approved = list(csv.DictReader(lines(reviews)))
            wanted = {registered_domain(url_parts(r["url"])[2]) for r in approved}
            ranks = {}
            for rank, domain in csv.reader(lines(data)):
                domain = domain.strip().lower().rstrip(".")
                if domain in wanted:
                    ranks[domain] = str(int(rank))
            manifest["reviews_sha256"] = hashlib.sha256(reviews.read_bytes()).hexdigest()
            for row in approved:
                group = registered_domain(url_parts(row["url"])[2])
                if (group not in ranks or row["decision"].strip() != "legitimate" or
                    not row["reviewer"].strip() or not row["evidence_ref"].strip()):
                    counts["unranked_or_unreviewed"] += 1
                    continue
                yield (row["url"], 0, row["reviewed_at"], ranks[group], row["evidence_ref"])
        else:
            raise ValueError("Unknown snapshot type.")

    records = []
    for url, label, date, source_id, evidence in observed():
        try:
            item = make_record(url, label, date, source, source_id, evidence)
        except (ValueError, UnicodeError):
            counts["invalid_url_or_time"] += 1
            continue
        if item["observed_at"] > collected_at:
            raise ValueError("Observation date exceeds the declared collection time.")
        item["snapshot_sha256"] = blobhash
        records.append(item)
    counts["imported"] = len(records)
    return {"manifest": manifest, "counts": dict(counts), "records": records}


def merge_snapshots(paths):
    """Preserve all contributing evidence. Quarantine contradictions at the URL level."""
    by_key = defaultdict(list)
    for path in paths:
        data = json.loads(path.read_text(encoding="utf-8-sig"))
        if data["manifest"]["schema"] != SCHEMA_VERSION:
            raise ValueError("Snapshot feature schema differs from this release.")
        for record in data["records"]:
            by_key[record["record_id"]].append(record)
    clean, conflicts, repeats = [], [], 0
    for key, group in sorted(by_key.items()):
        if len({r["label"] for r in group}) != 1:
            conflicts.append(key)
            continue
        ordered = sorted(group, key=lambda r: (r["observed_at"], r["source"], r["source_id"]))
        record = ordered[0].copy()
        record["provenance"] = [{k:r[k] for k in ("source","source_id","observed_at","evidence_ref","snapshot_sha256")}
                                for r in ordered]
        clean.append(record)
        repeats += len(ordered) - 1
    return clean, {"conflicts_quarantined": conflicts, "duplicate_observations": repeats}


def aggregate(records, labels, predictions, scores):
    tp = sum(a == p == 1 for a, p in zip(labels, predictions))
    tn = sum(a == p == 0 for a, p in zip(labels, predictions))
    fp = sum(a == 0 and p == 1 for a, p in zip(labels, predictions))
    fn = sum(a == 1 and p == 0 for a, p in zip(labels, predictions))
    safe = lambda x, y: x / y if y else None
    return {"count": len(records), "phishing": sum(labels), "legitimate": len(labels)-sum(labels),
            "domains": len({r["group_id"] for r in records}), "confusion": {"tn":tn,"fp":fp,"fn":fn,"tp":tp},
            "accuracy": safe(tp+tn, len(records)), "phishing_precision": safe(tp,tp+fp),
            "phishing_recall": safe(tp,tp+fn), "false_positive_rate": safe(fp,fp+tn),
            "phishing_f1": safe(2*tp,2*tp+fp+fn),
            "roc_auc": float(roc_auc_score(labels,scores)) if len(set(labels)) == 2 else None}


def temporal(records, release, since, cap=0):
    since = stamp(since)
    with (release/"split_manifest.csv").open(encoding="utf-8-sig", newline="") as f:
        seen = {r["group_id"] for r in csv.DictReader(f)}
    kept, counts, classes = [], Counter(), Counter()
    # A hash-based ordering avoids preferring the latest provider records within a class.
    for r in sorted(records, key=lambda x:x["record_id"]):
        if r["observed_at"] < since:
            counts["before_cutoff"] += 1
        elif r["group_id"] in seen:
            counts["domain_previously_seen"] += 1
        elif cap and classes[r["label"]] >= cap:
            counts["class_cap"] += 1
        else:
            kept.append(r)
            classes[r["label"]] += 1
    if not kept:
        raise ValueError("No eligible records remain after the date and domain restrictions.")
    bundle = load_release(release)
    labels = [r["label"] for r in kept]
    results = [predict(bundle, r["url_features"], arm="url_only") for r in kept]
    predictions = [int(r["verdict"] == "Phishing") for r in results]
    scores = [float(r["risk_score"]) for r in results]
    return {"release": release.name, "since": since, "classification": "url_only",
            "schema": SCHEMA_VERSION, "threshold": float(results[0]["threshold"]),
            "exclusions": dict(counts), "class_cap": cap, "sources": dict(Counter(r["source"] for r in kept)),
            "metrics": aggregate(kept, labels, predictions, scores),
            "predictions": [{"id":r["record_id"], "group":r["group_id"], "label":r["label"],
                             "prediction":p,"risk_score":s} for r,p,s in zip(kept,predictions,scores)]}


def write(path, data):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, indent=2, allow_nan=False) + "\n", encoding="utf-8")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="cmd", required=True)
    incoming = sub.add_parser("import")
    incoming.add_argument("--source", required=True, choices=["phishtank", "openphish", "tranco"])
    incoming.add_argument("--data", required=True, type=Path)
    incoming.add_argument("--collected-at", required=True)
    incoming.add_argument("--reviews", type=Path)
    incoming.add_argument("--out", required=True, type=Path)
    merged = sub.add_parser("export", help="Combine training snapshots; never include reserved temporal data.")
    holdout = sub.add_parser("temporal")
    for cmd in (merged, holdout):
        cmd.add_argument("--input", nargs="+", required=True, type=Path)
        cmd.add_argument("--out", required=True, type=Path)
    holdout.add_argument("--release", required=True, type=Path)
    holdout.add_argument("--since", required=True)
    holdout.add_argument("--limit-per-class", type=int, default=0)
    args = parser.parse_args()
    if args.cmd == "import":
        payload = import_snapshot(args.source, args.data, args.collected_at, args.reviews)
        write(args.out, payload)
        print("Imported observations:", payload["counts"])
        return
    records, audit = merge_snapshots(args.input)
    if args.cmd == "export":
        write(args.out, records)
        write(args.out.with_name(args.out.stem+"-audit.json"), audit)
        print("Exported reviewed records:",len(records))
    else:
        if args.limit_per_class < 0:
            parser.error("Class cap must be nonnegative.")
        report = temporal(records,args.release,args.since,args.limit_per_class)
        report["deduplication"] = audit
        write(args.out, report)
        print("Temporal evaluation:",report["metrics"])


if __name__ == "__main__":
    main()
