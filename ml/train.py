"""Reproduce a domain-disjoint model comparison and build an immutable release."""
import argparse
import csv
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import tempfile
import time

# Limit host resource use while live scans run in a separate process.
for name in ("OPENBLAS_NUM_THREADS", "OMP_NUM_THREADS", "MKL_NUM_THREADS"):
    os.environ[name] = "1"
os.environ.setdefault("KERAS_BACKEND", "jax")
os.environ.setdefault("JAX_PLATFORMS", "cpu")
os.environ.setdefault("JAX_NUM_CPU_DEVICES", "1")
os.environ.setdefault("TF_CPP_MIN_LOG_LEVEL", "2")

import joblib
import numpy as np
import sklearn
from sklearn.ensemble import RandomForestClassifier
from sklearn.feature_selection import SelectPercentile, f_classif
from sklearn.impute import SimpleImputer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import accuracy_score, brier_score_loss, confusion_matrix, f1_score
from sklearn.metrics import precision_score, recall_score, roc_auc_score, roc_curve
from sklearn.model_selection import StratifiedGroupKFold
from sklearn.pipeline import make_pipeline
from sklearn.preprocessing import StandardScaler
from sklearn.tree import DecisionTreeClassifier
from threadpoolctl import threadpool_limits
from xgboost import XGBClassifier

from .data import DEFAULT_DATA, ROOT, add_reviews, digest, load_benchmark, reserve
from .engine import ARMS, SCHEMA_VERSION, CorrelationFilter, DenseWeights, numeric_probabilities, probabilities
from .model_card import render
from .families import save_families


RNG_SEED = 714
OPTIONS = {
    "Logistic Regression": [0.2, 1.0],
    "Decision Tree": [5, 10],
    "Random Forest": [12, 22],
    "XGBoost": [4, 7],
    "Neural Network": [16, 32],
}
PARAM_NAMES = {"Logistic Regression": "C", "Decision Tree": "max_depth", "Random Forest": "max_depth",
               "XGBoost": "max_depth", "Neural Network": "hidden_units"}


def preprocess():
    return make_pipeline(SimpleImputer(strategy="median", add_indicator=True, keep_empty_features=True),
                         CorrelationFilter(), SelectPercentile(f_classif, percentile=90), StandardScaler())


def fit_classifier(name, value, X, y):
    if name == "Neural Network":
        import keras
        keras.backend.clear_session()
        keras.utils.set_random_seed(RNG_SEED)
        model = keras.Sequential([
            keras.Input(shape=(X.shape[1],)), keras.layers.Dense(value, activation="relu"),
            keras.layers.Dense(8, activation="relu"), keras.layers.Dense(1, activation="sigmoid"),
        ])
        model.compile(optimizer=keras.optimizers.Adam(learning_rate=0.004), loss="binary_crossentropy")
        model.fit(X.astype("float32"), y.astype("float32"), epochs=10, batch_size=256, verbose=0)
        frozen = DenseWeights(model.get_weights())
        # The tiny inference adapter avoids importing a training backend in the web process.
        np.testing.assert_allclose(np.asarray(model(X[:8].astype("float32"), training=False)).ravel(),
                                   frozen.predict_proba(X[:8])[:, 1], rtol=3e-5, atol=3e-5)
        return frozen
    if name == "Logistic Regression":
        estimator = LogisticRegression(C=value, max_iter=1200, random_state=RNG_SEED)
    elif name == "Decision Tree":
        estimator = DecisionTreeClassifier(max_depth=value, min_samples_leaf=6, random_state=RNG_SEED)
    elif name == "Random Forest":
        estimator = RandomForestClassifier(n_estimators=150, max_depth=value, min_samples_leaf=2,
                                           n_jobs=1, random_state=RNG_SEED)
    else:
        estimator = XGBClassifier(n_estimators=210, max_depth=value, learning_rate=0.08, subsample=0.9,
                                  colsample_bytree=0.9, eval_metric="logloss", n_jobs=1, random_state=RNG_SEED)
    return estimator.fit(X, y)


def classify_metrics(labels, scores, threshold):
    predicted = (scores >= threshold).astype(int)
    tn, fp, fn, tp = (int(v) for v in confusion_matrix(labels, predicted, labels=[0, 1]).ravel())
    return {"accuracy": float(accuracy_score(labels, predicted)),
            "precision": float(precision_score(labels, predicted, zero_division=0)),
            "recall": float(recall_score(labels, predicted, zero_division=0)),
            "f1": float(f1_score(labels, predicted, zero_division=0)),
            "roc_auc": float(roc_auc_score(labels, scores)), "false_positive_rate": fp / (fp + tn),
            "brier_score": float(brier_score_loss(labels, scores)),
            "counts": {"tp": tp, "tn": tn, "fp": fp, "fn": fn}, "n": len(labels)}


def threshold_on_validation(labels, scores, max_fpr):
    # Youden's J ranks thresholds by balanced accuracy; break ties on lower FPR.
    fpr, tpr, cuts = roc_curve(labels, scores, drop_intermediate=False)
    choices = [(tpr[i] - fpr[i], -fpr[i], float(cuts[i])) for i in range(len(cuts))
               if fpr[i] <= max_fpr and np.isfinite(cuts[i])]
    return max(choices)[2] if choices else float(np.nextafter(max(scores), 1.0))


def format_split(records, splits, path):
    summary = {}
    with path.open("w", newline="", encoding="utf-8") as handle:
        out = csv.writer(handle)
        out.writerow(["record_id", "group_id", "split", "label", "source", "observed_at"])
        for split, indices in splits.items():
            portion = [records[i] for i in indices]
            positives = sum(row["label"] for row in portion)
            summary[split] = {"rows": len(portion), "domains": len({row["group"] for row in portion}),
                              "phishing": positives, "legitimate": len(portion) - positives}
            for row in portion:
                out.writerow([row["record_id"], row["group"], split, row["label"],
                              row["source"], row.get("observed_at", "2020-05")])
    return summary


def candidate(name, y, val_X, val_y, folds, fold_data, full_pre, train_X, max_fpr):
    best_mean, best_oof, best_setting = -1, None, None
    trials = []
    for setting in OPTIONS[name]:
        oof = np.empty(len(y), dtype=float)
        aucs = []
        for (a, b), (xa, xb) in zip(folds, fold_data):
            est = fit_classifier(name, setting, xa, y[a])
            oof[b] = est.predict_proba(xb)[:, 1]
            aucs.append(float(roc_auc_score(y[b], oof[b])))
        mean = float(np.mean(aucs))
        trials.append({PARAM_NAMES[name]: setting, "grouped_fold_auc": aucs, "mean_auc": mean})
        if mean > best_mean:
            best_mean, best_oof, best_setting = mean, oof, setting
    clipped = np.clip(best_oof, 1e-7, 1 - 1e-7)
    calibrator = LogisticRegression(C=1e4, max_iter=500).fit(np.log(clipped / (1 - clipped))[:,None], y)
    model = {"name": name, "preprocessor": full_pre, "classifier": fit_classifier(name, best_setting, train_X, y),
             "calibrator": calibrator, "threshold": 0.5}
    scores = probabilities(model, val_X)
    model["threshold"] = threshold_on_validation(val_y, scores, max_fpr)
    metrics = classify_metrics(val_y, scores, model["threshold"])
    details = dict(algorithm=name, trials=trials, selected_parameter={PARAM_NAMES[name]: best_setting},
                   threshold=model["threshold"], validation=metrics)
    return model, details


def feature_importance(model, X, y, names):
    # Permute the original raw column so its missing indicator moves with the value.
    rng = np.random.default_rng(RNG_SEED)
    baseline = roc_auc_score(y, probabilities(model, X))
    impact = {}
    for i, name in enumerate(names):
        trial = X.copy()
        trial[:, i] = rng.permutation(trial[:, i])
        impact[name] = round(float(baseline - roc_auc_score(y, probabilities(model, trial))), 5)
    return dict(sorted(impact.items(), key=lambda pair: -pair[1]))


def build(args, stage):
    records, cleaning = load_benchmark(args.csv)
    splits = reserve(records)
    for row in records:
        row["group"] = digest(row["group"])
    review_counts = add_reviews(args.reviewed, records, splits)
    all_X = np.array([row["values"] for row in records], dtype=float)
    all_y = np.array([row["label"] for row in records], dtype=int)
    groups = np.array([row["group"] for row in records])
    tr, va, te = (np.array(splits[k], dtype=int) for k in ("train", "validation", "test"))
    splitter = StratifiedGroupKFold(n_splits=3, shuffle=True, random_state=RNG_SEED)
    folds = list(splitter.split(all_X[tr], all_y[tr], groups[tr]))
    for a,b in folds:
        if set(groups[tr[a]]) & set(groups[tr[b]]) or len(set(all_y[tr[b]])) != 2:
            raise ValueError("Invalid training-fold group separation or labels.")
    summary = {"schema_version": SCHEMA_VERSION, "created_at": datetime.now(timezone.utc).isoformat(),
               "dataset_file": args.csv.name, "dataset_sha256": hashlib.sha256(args.csv.read_bytes()).hexdigest(),
               "cleaning": cleaning, "reviews": review_counts,
               "split_counts": format_split(records, splits, stage / "split_manifest.csv"),
               "validation_false_positive_limit": args.max_fpr, "validation_candidates": [], "selected": {}, "test": {},
               "protocol": "Three stratified group folds, two settings per family, out-of-fold sigmoid calibration. "
                           "Choose threshold for greatest balanced accuracy within the validation FPR cap; select balanced accuracy, "
                           "then F1, then ROC-AUC. One domain belongs to only one split."}
    models, families = {}, {}
    with threadpool_limits(limits=1):
        for arm, names in ARMS.items():
            X = all_X[:, :len(names)]
            fold_data = []
            for a, b in folds:
                pre = preprocess().fit(X[tr[a]], all_y[tr[a]])
                fold_data.append((pre.transform(X[tr[a]]), pre.transform(X[tr[b]])))
            full_pre = preprocess().fit(X[tr], all_y[tr])
            train_X = full_pre.transform(X[tr])
            top_rank = None
            for name in OPTIONS:
                t0 = time.perf_counter()
                model, details = candidate(name, all_y[tr], X[va], all_y[va], folds, fold_data,
                                           full_pre, train_X, args.max_fpr)
                m = details["validation"]
                if arm == "combined":
                    families[name] = dict(model)
                rank = (m["recall"] - m["false_positive_rate"], m["f1"], m["roc_auc"])
                summary["validation_candidates"].append({"arm": arm, "elapsed_seconds": round(time.perf_counter()-t0, 3), **details})
                if top_rank is None or rank > top_rank:
                    models[arm] = model
                    summary["selected"][arm] = {"algorithm": name, "threshold": model["threshold"],
                                                "validation": m, "selected_parameter": details["selected_parameter"]}
                    top_rank = rank
                print(f"{arm}: {name} validated. Accuracy {m['accuracy']:.3f}, recall {m['recall']:.3f}.", flush=True)
            summary["selected"][arm]["permutation_auc_decrease"] = feature_importance(models[arm], X[va], all_y[va], names)
        from .ensemble import select_branch
        select_branch(records, splits, models, summary)
    # Only the two frozen winners are evaluated on the reserved cohort. Routine review
    # jobs produce validation evidence and keep the final test closed.
    if not args.validation_only and (args.evaluate_test or args.reviewed is None):
        with (stage / "heldout_predictions.csv").open("w", encoding="utf-8", newline="") as handle:
            out = csv.writer(handle)
            out.writerow(["record_id", "label", "url_only", "combined"])
            scored = {}
            for arm, names in ARMS.items():
                scored[arm] = probabilities(models[arm], all_X[te, :len(names)], [records[i].get("tokens") for i in te])
                summary["test"][arm] = classify_metrics(all_y[te], scored[arm], models[arm]["threshold"])
            out.writerows((records[i]["record_id"], int(all_y[i]), a, b)
                          for i, a, b in zip(te, scored["url_only"], scored["combined"]))
        held = summary["test"]["combined"]
        summary["test_families"] = {
            name: classify_metrics(all_y[te], numeric_probabilities(model,all_X[te]),model["threshold"])
            for name,model in families.items()
        }
        summary["accuracy_target"] = {"required": 0.95, "actual": held["accuracy"], "met": held["accuracy"] >= 0.95}
    version = args.output.name
    bundle = {"models": models, "schema_version": SCHEMA_VERSION, "version": version}
    joblib.dump(bundle, stage / "model.joblib", compress=3)
    fingerprint = hashlib.sha256((stage / "model.joblib").read_bytes()).hexdigest()
    manifest = dict(schema_version=SCHEMA_VERSION, version=version, features=ARMS, sha256=fingerprint,
                    sklearn_version=sklearn.__version__, created_at=summary["created_at"],
                    families_sha256=save_families(stage, families))
    for path, obj in [("manifest.json", manifest), ("metrics.json", summary)]:
        (stage / path).write_text(json.dumps(obj, indent=2, allow_nan=False), encoding="utf-8")
    render(stage)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--csv", type=Path, default=DEFAULT_DATA)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--reviewed", type=Path)
    parser.add_argument("--max-fpr", type=float, default=.08, help="Validation false-warning rate budget.")
    parser.add_argument("--validation-only", action="store_true", help="Freeze the release without opening the final holdout.")
    parser.add_argument("--evaluate-test", action="store_true", help="Open the frozen historical held-out cohort.")
    args = parser.parse_args()
    if not 0 < args.max_fpr < 1:
        parser.error("--max-fpr must be between 0 and 1.")
    dest = args.output.resolve()
    if dest.exists() and (not dest.is_dir() or any(dest.iterdir())):
        parser.error("Choose a new release directory to preserve the preceding release.")
    dest.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=dest.parent, prefix=".training-") as tmp:
        stage = Path(tmp) / "release"
        stage.mkdir()
        build(args, stage)
        if dest.exists():
            dest.rmdir()
        stage.rename(dest)
    print(f"Saved release to {dest}", flush=True)


if __name__ == "__main__":
    main()
