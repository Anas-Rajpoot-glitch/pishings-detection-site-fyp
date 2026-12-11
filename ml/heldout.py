"""Score an already-frozen release once, using the original reserved domain split."""
import argparse
import csv
import hashlib
import json
from pathlib import Path

import joblib
import numpy as np

from .data import DEFAULT_DATA, digest, load_benchmark
from .engine import ARMS, load_release, numeric_probabilities, probabilities
from .model_card import render


def score(folder, dataset):
    from .train import classify_metrics
    report=json.loads((folder/"metrics.json").read_text(encoding="utf-8"))
    manifest=json.loads((folder/"manifest.json").read_text(encoding="utf-8"))
    if report["test"] or (folder/"heldout_predictions.csv").exists():
        raise ValueError("This release has already opened its held-out evaluation.")
    if hashlib.sha256(dataset.read_bytes()).hexdigest()!=report["dataset_sha256"]:
        raise ValueError("Dataset fingerprint differs from the frozen release.")
    bundle=load_release(folder)
    with (folder/"split_manifest.csv").open(encoding="utf-8") as f:
        membership={r["record_id"]:r["group_id"] for r in csv.DictReader(f) if r["split"]=="test"}
    records,_=load_benchmark(dataset)
    selected=[r for r in records if r["record_id"] in membership]
    if len(selected)!=len(membership) or any(digest(r["group"])!=membership[r["record_id"]] for r in selected):
        raise ValueError("Frozen holdout IDs or domain groups do not match.")
    x=np.array([r["values"] for r in selected])
    y=np.array([r["label"] for r in selected])
    tokens=[r.get("tokens") for r in selected]
    scored={}
    for arm, names in ARMS.items():
        model=bundle["models"][arm]
        scored[arm]=probabilities(model,x[:,:len(names)],tokens)
        report["test"][arm]=classify_metrics(y,scored[arm],model["threshold"])
    if manifest.get("families_sha256"):
        family_path=folder/"families.joblib"
        if hashlib.sha256(family_path.read_bytes()).hexdigest()!=manifest["families_sha256"]:
            raise ValueError("Classifier comparison fingerprint differs.")
        families=joblib.load(family_path)["models"]
        report["test_families"]={name:classify_metrics(y,numeric_probabilities(model,x),model["threshold"])
                                 for name,model in families.items()}
    accuracy=report["test"]["combined"]["accuracy"]
    report["accuracy_target"]={"required":0.95,"actual":accuracy,"met":accuracy>=0.95}
    report["evaluated_model_sha256"]=manifest["sha256"]
    draft=folder/"holdout-scores.pending"
    with draft.open("w",encoding="utf-8",newline="") as handle:
        out=csv.writer(handle)
        out.writerow(["record_id","label","url_only","combined"])
        out.writerows((r["record_id"],r["label"],a,b) for r,a,b in zip(selected,scored["url_only"],scored["combined"]))
    mdraft=folder/"metrics.pending"
    mdraft.write_text(json.dumps(report,indent=2,allow_nan=False),encoding="utf-8")
    draft.replace(folder/"heldout_predictions.csv")
    mdraft.replace(folder/"metrics.json")
    render(folder)
    print(json.dumps(report["test"],indent=2),flush=True)


if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--release",type=Path,required=True)
    p.add_argument("--csv",type=Path,default=DEFAULT_DATA)
    args=p.parse_args()
    score(args.release,args.csv)
