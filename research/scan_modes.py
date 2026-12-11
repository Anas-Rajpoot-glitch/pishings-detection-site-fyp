"""Replay current scan modes on the frozen external cohort without visiting its URLs."""
import json
import argparse
from collections import Counter
from pathlib import Path

from app.collector import HTML_LIMIT, page_fields
from app.network import Unavailable, public_url
from ml.engine import lexical, load_release, predict, registered_domain, url_parts
from research.independent import ARCHIVE, FILE_SHA, RESULTS, digest, file_fingerprint, groups_for


def main(strict=False):
    import pyarrow.parquet as pq

    if file_fingerprint(ARCHIVE) != FILE_SHA:
        raise ValueError("Unexpected archive fingerprint")
    release = Path(__file__).resolve().parents[1] / "models/enhanced"
    model = load_release(release)
    frozen = json.loads((RESULTS / "independent-cohort.json").read_text(encoding="utf-8"))
    records = {r["archive_id"]: r for r in frozen["rows"]}
    if groups_for(release) & {r["group_id"] for r in records.values()}:
        raise ValueError("Cohort overlaps model development")
    counts = {"combined": Counter(), "url_only": Counter()}
    excluded = 0
    if strict:
        from ml.train_kaggle import read_rows
        from ml.url_intelligence import decision, url_risk
        training_domains = {row[3] for row in read_rows()[0]}
    for batch in pq.ParquetFile(ARCHIVE).iter_batches(batch_size=16, columns=["sha256","url","html"]):
        for row in batch.to_pylist():
            item = records.pop(row["sha256"], None)
            if item is None:
                continue
            url = public_url(row["url"])
            html = row["html"] or ""
            raw = html.encode("utf-8")
            domain = registered_domain(url_parts(url)[2])
            if digest(raw) != item["html_sha256"] or digest(domain.encode()) != item["group_id"]:
                raise ValueError("Archived evidence changed")
            if strict and domain in training_domains:
                excluded += 1
                continue
            fields = lexical(url)
            mode = "url_only"
            if 0 < len(raw) <= HTML_LIMIT:
                try:
                    fields.update(page_fields(html, url))
                    mode = "combined"
                except Unavailable:
                    pass
            outcome = predict(model, fields, arm=mode)
            verdict = decision(mode=="combined",outcome,url_risk(url)) if strict else outcome["verdict"]
            if verdict=="Inconclusive":
                counts[mode]["inconclusive_phishing" if item["label"] else "inconclusive_legitimate"]+=1
                continue
            flagged = verdict == "Phishing"
            key = ("tp" if flagged else "fn") if item["label"] else ("fp" if flagged else "tn")
            counts[mode][key] += 1
    if records:
        raise ValueError("Missing archived records")
    total = counts["combined"] + counts["url_only"]
    report = {"model_sha256":file_fingerprint(release / "model.joblib"), "archive_sha256":FILE_SHA,
              "html_limit_bytes":HTML_LIMIT, "counts_by_mode":counts, "total":sum(total.values()),
              "correct":total["tp"]+total["tn"], "confusion":total,
              "scope":"Archived HTML and URL replay. Live HTTP, TLS, registration and timing are unobserved."}
    filename="scan-modes.json"
    if strict:
        filename="strict-scan-modes.json"
        report.update(excluded_kaggle_domains=excluded,index_lookup_used=False)
    (RESULTS / filename).write_text(json.dumps(report,indent=2), encoding="utf-8")
    print(json.dumps(report))


if __name__ == "__main__":
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--strict",action="store_true")
    main(parser.parse_args().strict)
