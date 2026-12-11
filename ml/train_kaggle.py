"""Build the offline reputation index and URL-text model from the Kaggle ZIP."""
import csv
import hashlib
import io
import json
import os
import tempfile
import zipfile
from collections import Counter
from urllib.parse import urlsplit

import numpy as np
from sklearn.linear_model import SGDClassifier
from sklearn.metrics import confusion_matrix, roc_auc_score

from app.network import InputError, public_url
from ml.engine import registered_domain
from ml.url_intelligence import ARTIFACT, ROOT, TEXT, digest, text_features

ARCHIVE = ROOT / "data/kaggle-phishing-site-urls.zip"
EXPECTED_SHA = "d2076cdfb371b9da65b7b8b8fcf71d2b1a7544f5002345fde0e5f15c9d6eb61f"


def read_rows():
    rows, labels_by_target, counts = {}, {}, Counter()
    with zipfile.ZipFile(ARCHIVE) as archive, archive.open("phishing_site_urls.csv") as raw:
        for row in csv.DictReader(io.TextIOWrapper(raw, encoding="utf-8-sig")):
            counts["source_rows"] += 1
            label = {"good": 0, "bad": 1}[row["Label"].strip().lower()]
            address = row["URL"].strip()
            explicit = address.lower().startswith(("http://", "https://"))
            try:
                url = public_url(address if explicit else "https://" + address)
            except (InputError, UnicodeError):
                counts["unsupported"] += 1
                continue
            target = url.split("://", 1)[1]
            key = url if explicit else "//" + target
            if key in rows:
                counts["repeated_keys"] += 1
            rows[key] = label
            labels_by_target[target] = labels_by_target.get(target, 0) | (1 << label)
    cleaned = []
    for key, label in rows.items():
        url = "https:" + key if key.startswith("//") else key
        if labels_by_target[url.split("://", 1)[1]] == 3:
            counts["conflicting_keys"] += 1
            continue
        group = registered_domain(urlsplit(url).hostname)
        cleaned.append((key, url, label, group))
    return cleaned, counts


def classifier():
    return SGDClassifier(loss="log_loss", alpha=1e-6, average=True, random_state=714)


def main():
    if hashlib.sha256(ARCHIVE.read_bytes()).hexdigest() != EXPECTED_SHA:
        raise ValueError("Unexpected Kaggle archive fingerprint")
    rows, counts = read_rows()
    rng = np.random.default_rng(714)
    rng.shuffle(rows)
    labels = np.array([r[2] for r in rows])
    # Identical registrable domains always go to the same evaluation partition.
    groups = {r[3] for r in rows}
    test_domains = {g for g in groups if int(digest(g)[:8], 16) % 5 == 0}
    held = np.array([r[3] in test_domains for r in rows])
    evaluation, deployment = classifier(), classifier()
    for start in range(0, len(rows), 2048):
        batch = rows[start:start+2048]
        x = TEXT.transform(text_features(r[1]) for r in batch)
        y = labels[start:start+len(batch)]
        train = ~held[start:start+len(batch)]
        evaluation.partial_fit(x[train], y[train], classes=[0, 1])
        deployment.partial_fit(x, y, classes=[0, 1])
    selected = [r for r,is_test in zip(rows,held) if is_test]
    scores=[]
    for start in range(0,len(selected),2048):
        x=TEXT.transform(text_features(r[1]) for r in selected[start:start+2048])
        scores.extend(evaluation.predict_proba(x)[:,1])
    scores=np.array(scores)
    y=labels[held]
    bad_keys=sorted(digest(r[0]).encode("ascii") for r in rows if r[2])
    version="kaggle-v1-"+EXPECTED_SHA[:12]
    report={"source":"https://www.kaggle.com/datasets/taruntiwarihp/phishing-site-urls",
            "archive_sha256":EXPECTED_SHA,"cleaning":dict(counts),"deployment_rows":len(rows),
            "deployment_phishing":int(labels.sum()),"exact_bad_keys":len(bad_keys),
            "evaluation_training_rows":int((~held).sum()),"evaluation_test_rows":len(selected),
            "evaluation_training_domains":len(groups-test_domains),"evaluation_test_domains":len(test_domains),
            "evaluation":"Separate domain-held-out estimator, model only, exact lookup disabled. Serving estimator fitted to all cleaned rows.",
            "model_only_auc":float(roc_auc_score(y,scores)),
            "model_only_accuracy_at_0.5":float(((scores>=0.5)==y).mean()),
            "confusion_at_0.9_TN_FP_FN_TP":confusion_matrix(y,scores>=0.9).ravel().tolist(),"version":version}
    ARTIFACT.parent.mkdir(parents=True,exist_ok=True)
    with tempfile.TemporaryDirectory(dir=ARTIFACT.parent) as tmp:
        dest=os.path.join(tmp,"bundle.npz")
        np.savez_compressed(dest, weights=deployment.coef_[0], intercept=deployment.intercept_[0],
                            bad_keys=np.asarray(bad_keys,dtype="S64"),version=version)
        os.replace(dest,ARTIFACT)
    (ARTIFACT.parent/"training.json").write_text(json.dumps(report,indent=2),encoding="utf-8")
    print(json.dumps(report),flush=True)


if __name__=="__main__":
    main()
