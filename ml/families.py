"""Export or reproduce the five fixed combined classifiers for side-by-side scan results."""
import argparse
import hashlib
import json
import os
from pathlib import Path
for name in ("OPENBLAS_NUM_THREADS","OMP_NUM_THREADS","MKL_NUM_THREADS"):
    os.environ[name]="1"

import joblib
import numpy as np
from sklearn.linear_model import LogisticRegression
from sklearn.model_selection import StratifiedGroupKFold

from .data import DEFAULT_DATA, digest, load_benchmark, reserve
from .engine import ARMS, SCHEMA_VERSION, numeric_probabilities


def save_families(folder, models):
    target=folder/"families.joblib"
    draft=folder/"families-pending.joblib"
    joblib.dump({"schema_version":SCHEMA_VERSION,"models":models},draft,compress=3)
    sha=hashlib.sha256(draft.read_bytes()).hexdigest()
    draft.replace(target)
    return sha


def reproduce(folder, csv):
    from .train import RNG_SEED, classify_metrics, fit_classifier, preprocess
    summary=json.loads((folder/"metrics.json").read_text())
    if hashlib.sha256(csv.read_bytes()).hexdigest()!=summary["dataset_sha256"]:
        raise ValueError("The benchmark fingerprint changed.")
    records,_=load_benchmark(csv)
    splits=reserve(records)
    tr,va=(np.array(splits[k]) for k in ("train","validation"))
    groups=np.array([digest(r["group"]) for r in records])
    X=np.array([r["values"] for r in records])
    y=np.array([r["label"] for r in records])
    folds=list(StratifiedGroupKFold(3,shuffle=True,random_state=RNG_SEED).split(tr,y[tr],groups[tr]))
    prepared=[]
    for a,b in folds:
        pre=preprocess().fit(X[tr[a]],y[tr[a]])
        prepared.append((pre.transform(X[tr[a]]),pre.transform(X[tr[b]])))
    pre=preprocess().fit(X[tr],y[tr])
    train_x=pre.transform(X[tr])
    models, measured = {}, {}
    for row in summary["validation_candidates"]:
        if row["arm"]!="combined":
            continue
        name=row["algorithm"]
        setting=next(iter(row["selected_parameter"].values()))
        oof=np.empty(len(tr))
        for (a,b),(xa,xb) in zip(folds,prepared):
            est=fit_classifier(name,setting,xa,y[tr[a]])
            oof[b]=est.predict_proba(xb)[:,1]
        clipped=np.clip(oof,1e-7,1-1e-7)
        cal=LogisticRegression(C=1e4,max_iter=500).fit(np.log(clipped/(1-clipped))[:,None],y[tr])
        model={"name":name,"classifier":fit_classifier(name,setting,train_x,y[tr]),"preprocessor":pre,
               "calibrator":cal,"threshold":row["threshold"]}
        actual=classify_metrics(y[va],numeric_probabilities(model,X[va]),row["threshold"])
        observed_delta=max(abs(actual["counts"][k]-row["validation"]["counts"][k]) for k in actual["counts"])
        if observed_delta > 2:
            raise ValueError(f"Validation predictions differ for {name}: {actual['counts']} vs {row['validation']['counts']}.")
        measured[name]={"metrics":actual,"maximum_count_difference":observed_delta}
        models[name]=model
        print(name,"reproduced validation counts",actual["counts"],flush=True)
    if len(models)!=5:
        raise ValueError("Expected the five classifier families.")
    manifest=json.loads((folder/"manifest.json").read_text())
    manifest["families_sha256"]=save_families(folder,models)
    (folder/"family-validation.json").write_text(json.dumps(measured,indent=2),encoding="utf-8")
    (folder/"manifest.json").write_text(json.dumps(manifest,indent=2),encoding="utf-8")
    print("Verified five-model bundle",manifest["families_sha256"],flush=True)


if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--release",type=Path,required=True)
    p.add_argument("--csv",type=Path,default=DEFAULT_DATA)
    args=p.parse_args()
    from threadpoolctl import threadpool_limits
    with threadpool_limits(limits=1):
        reproduce(args.release,args.csv)
