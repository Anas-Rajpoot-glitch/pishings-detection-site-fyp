"""Compare a training-only character ensemble before final evaluation."""
import argparse
import hashlib
import json
from pathlib import Path

import joblib
import numpy as np
from sklearn.linear_model import LogisticRegression, SGDClassifier
from sklearn.metrics import roc_auc_score
from sklearn.model_selection import StratifiedGroupKFold

from .data import DEFAULT_DATA, digest, load_benchmark, reserve
from .engine import (ARMS, load_release, mixed_probabilities, numeric_probabilities, text_probabilities)
from .tokens import sparse_rows


def sigmoid_fit(margins, y):
    return LogisticRegression(C=100, max_iter=500).fit(np.asarray(margins).reshape(-1,1), y)


def select_branch(records, splits, models, report):
    from .train import RNG_SEED, classify_metrics, fit_classifier, preprocess, threshold_on_validation
    labels = np.array([r["label"] for r in records])
    groups = np.array([r["group"] for r in records])
    x = np.array([r["values"] for r in records])
    tr, va = (np.array(splits[name]) for name in ("train","validation"))
    y = labels[tr]
    folds = list(StratifiedGroupKFold(3, shuffle=True, random_state=RNG_SEED)
                 .split(tr,y,groups=groups[tr]))
    text = sparse_rows([r.get("tokens") for r in records])
    text_train = text[tr]
    best_auc = -1
    text_trials = []
    for alpha in (0.00003, 0.0001, 0.0003):
        oof = np.empty(len(tr))
        fold_aucs = []
        for a,b in folds:
            estimator = SGDClassifier(loss="log_loss", alpha=alpha, max_iter=100, tol=1e-4, random_state=RNG_SEED)
            estimator.fit(text_train[a], y[a])
            oof[b] = estimator.decision_function(text_train[b])
            fold_aucs.append(float(roc_auc_score(y[b], oof[b])))
        mean_auc = float(np.mean(fold_aucs))
        text_trials.append({"alpha":alpha,"mean_group_fold_auc":mean_auc})
        if mean_auc > best_auc:
            best_auc, margins, choice = mean_auc, oof, alpha
    text_model = SGDClassifier(loss="log_loss", alpha=choice, max_iter=100, tol=1e-4, random_state=RNG_SEED)
    text_model.fit(text_train, y)
    text_cal = sigmoid_fit(margins, y)
    text_oof = text_cal.predict_proba(margins[:,None])[:,1]
    text_val = text_cal.predict_proba(text_model.decision_function(text[va])[:,None])[:,1]
    report["ensemble_comparison"] = {"text_trials":text_trials, "selected_alpha":choice, "arms":{}}
    for arm, fields in ARMS.items():
        model = models[arm]
        chosen = report["selected"][arm]
        name = chosen["algorithm"]
        param = next(iter(chosen["selected_parameter"].values()))
        X = x[:, :len(fields)]
        num_oof = np.empty(len(tr))
        for a,b in folds:
            pre = preprocess().fit(X[tr[a]], y[a])
            classifier = fit_classifier(name,param,pre.transform(X[tr[a]]),y[a])
            num_oof[b] = numeric_probabilities({"preprocessor":pre,"classifier":classifier,"calibrator":model["calibrator"]}, X[tr[b]])
        val_numeric = numeric_probabilities(model,X[va])
        weights = (.15,.30,.45,.60,.75)
        weight = max(weights, key=lambda w: roc_auc_score(y, (1-w)*num_oof+w*text_oof))
        mix = np.clip((1-weight)*num_oof+weight*text_oof,1e-7,1-1e-7)
        branch = {"weight":weight, "classifier":text_model, "calibrator":text_cal,
                  "blend_calibrator":sigmoid_fit(np.log(mix/(1-mix)),y)}
        proposed = mixed_probabilities(branch,val_numeric,text_val)
        cutoff = threshold_on_validation(labels[va],proposed,report["validation_false_positive_limit"])
        score = classify_metrics(labels[va],proposed,cutoff)
        def rank(m):
            return m["recall"]-m["false_positive_rate"],m["f1"],m["roc_auc"]
        preferred = rank(score) > rank(chosen["validation"])
        report["ensemble_comparison"]["arms"][arm] = {
            "weight":weight, "threshold":cutoff, "validation":score, "adopted":preferred,
            "numeric_validation":chosen["validation"], "numeric_threshold":model["threshold"],
        }
        if preferred:
            model.update(text_branch=branch, numeric_threshold=model["threshold"], threshold=cutoff, name=name+" + URL text")
            chosen.update(algorithm=model["name"],threshold=cutoff,validation=score)
        print(f"{arm}: text blend validation accuracy {score['accuracy']:.4f}, FPR {score['false_positive_rate']:.4f}, adopted={preferred}",flush=True)


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--release", type=Path, required=True)
    parser.add_argument("--csv",type=Path,default=DEFAULT_DATA)
    args=parser.parse_args()
    folder=args.release
    metrics=json.loads((folder/"metrics.json").read_text())
    if metrics["test"] or "ensemble_comparison" in metrics:
        parser.error("Compare only a fresh validation-only release once.")
    if hashlib.sha256(args.csv.read_bytes()).hexdigest()!=metrics["dataset_sha256"]:
        parser.error("The benchmark fingerprint differs from the frozen source.")
    bundle=load_release(folder)
    records,_=load_benchmark(args.csv)
    splits=reserve(records)
    for row in records:
        row["group"]=digest(row["group"])
    select_branch(records,splits,bundle["models"],metrics)
    file=folder/"model.joblib"
    draft=folder/"candidate.joblib"
    joblib.dump(bundle,draft,compress=3)
    manifest=json.loads((folder/"manifest.json").read_text())
    manifest["sha256"]=hashlib.sha256(draft.read_bytes()).hexdigest()
    draft.replace(file)
    (folder/"manifest.json").write_text(json.dumps(manifest,indent=2),encoding="utf-8")
    (folder/"metrics.json").write_text(json.dumps(metrics,indent=2,allow_nan=False),encoding="utf-8")
    from .model_card import render
    render(folder)
    print("Decision frozen; artifact SHA-256",manifest["sha256"],flush=True)


if __name__=="__main__":
    main()
