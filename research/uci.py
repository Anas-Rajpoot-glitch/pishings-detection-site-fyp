"""Run an independent feature-table benchmark on UCI Phishing Websites, dataset 327."""
import argparse
import hashlib
import json
from pathlib import Path
from zipfile import ZipFile

import numpy as np
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import accuracy_score, confusion_matrix, f1_score, precision_score, recall_score, roc_auc_score
from sklearn.model_selection import GroupShuffleSplit
import sklearn

HERE = Path(__file__).resolve().parent
DIGEST = "514f582cb44cba17251baf1d59f64cddff16efa2b644d091ce8d2a1e8d492940"


def run(archive):
    if hashlib.sha256(archive.read_bytes()).hexdigest() != DIGEST:
        raise ValueError("The file differs from the documented UCI archive. Check its source and version.")
    with ZipFile(archive) as bundle:
        arff = bundle.read("Training Dataset.arff").decode("ascii")
    header, body = arff.split("@data", 1)
    attributes = [line.split()[1] for line in header.splitlines() if line.startswith("@attribute")]
    matrix = np.array([[int(v.strip()) for v in line.split(",")]
                       for line in body.splitlines() if line.strip()], dtype=np.int8)
    if matrix.shape != (11055, 31) or attributes[-1] != "Result" or set(matrix[:, -1]) != {-1, 1}:
        raise ValueError("Unsupported UCI schema.")
    features = matrix[:, :-1]
    phishing = (matrix[:, -1] == -1).astype(int)
    # Original URLs are absent; keep identical observable profiles together.
    _, groups = np.unique(features, axis=0, return_inverse=True)
    train, test = next(GroupShuffleSplit(n_splits=1, test_size=0.20, random_state=17)
                       .split(features, phishing, groups=groups))
    clf = RandomForestClassifier(n_estimators=160, n_jobs=1, random_state=17)
    clf.fit(features[train], phishing[train])
    prob = clf.predict_proba(features[test])[:, list(clf.classes_).index(1)]
    actual, pred = phishing[test], (prob >= .5).astype(int)
    tn, fp, fn, tp = confusion_matrix(actual, pred, labels=[0,1]).ravel().tolist()
    return {
        "source": "https://archive.ics.uci.edu/dataset/327/phishing+websites",
        "dataset_doi": "10.24432/C51W2X", "license": "CC BY 4.0", "archive_sha256": DIGEST,
        "artifact": "Training Dataset.arff", "rows": len(features), "features": features.shape[1],
        "label_mapping": {"-1": "phishing", "1": "legitimate"},
        "model": "RandomForestClassifier(n_estimators=160, random_state=17)",
        "sklearn": sklearn.__version__, "threshold": 0.50,
        "split": "GroupShuffleSplit(random_state=17, test_size=0.20); identical feature rows form a group",
        "unique_profiles": int(len(np.unique(groups))), "training_rows": len(train), "test_rows": len(test),
        "shared_profiles": len(set(groups[train]) & set(groups[test])),
        "confusion": {"tn": tn, "fp": fp, "fn": fn, "tp": tp},
        "accuracy": float(accuracy_score(actual, pred)), "precision": float(precision_score(actual, pred)),
        "recall": float(recall_score(actual, pred)), "f1": float(f1_score(actual, pred)),
        "false_positive_rate": fp / (tn + fp), "roc_auc": float(roc_auc_score(actual, prob)),
        "applicability": "This historical feature table lacks domain identifiers. Domain and date independence cannot be verified. The model is used only for this benchmark."
    }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--archive", type=Path, default=HERE / "data" / "uci-327.zip")
    parser.add_argument("--out", type=Path, default=HERE / "results" / "uci.json")
    args = parser.parse_args()
    result = run(args.archive)
    args.out.parent.mkdir(exist_ok=True, parents=True)
    args.out.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    print(f"UCI feature-table accuracy {result['accuracy']:.2%}; {result['test_rows']} test rows. {args.out}")
