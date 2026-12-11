"""A frozen, offline comparison on PhreshPhish archived test pages.

Run from the project root. Source webpages are never requested or rendered.
"""
import argparse
from collections import Counter, defaultdict
import csv
from itertools import combinations
import gzip
import hashlib
import json
from pathlib import Path
from statistics import NormalDist

import numpy as np
import joblib
from bs4 import BeautifulSoup
from scipy.stats import binomtest
from sklearn.metrics import roc_auc_score
from app.collector import page_fields
from app.network import InputError, Unavailable, public_url
from ml.engine import lexical, load_release, predict, registered_domain, url_parts

HERE = Path(__file__).resolve().parent
RESULTS = HERE/"results"
REVISION = "eca603e0ecd4f698f8d4d226c088659e72681239"
SHARD = "data/test-000.parquet"
FILE_SHA = "9ae7908b64cc75669e4be4cbd0fec884ac2b3f4984211eacfbf013a2ada12851"
SOURCE = f"https://huggingface.co/datasets/phreshphish/phreshphish/resolve/{REVISION}/{SHARD}"
ARCHIVE = HERE/".archive-work"/"test-000.parquet"
FEATURES = RESULTS/"independent-features.json.gz"
MAX_BYTES = 262144
CAP_PER_CLASS = 300
N_BOOT = 3000
SEED = 20261209


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def json_file(path, obj):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(obj, indent=2, allow_nan=False) + "\n", encoding="utf-8")


def file_fingerprint(path):
    with path.open("rb") as file:
        return hashlib.file_digest(file, "sha256").hexdigest()


def fetch(path):
    import requests
    if path.exists():
        if file_fingerprint(path) != FILE_SHA:
            raise ValueError("Existing archive has the wrong SHA-256.")
        return
    path.parent.mkdir(parents=True, exist_ok=True)
    temp = path.with_suffix(".part")
    with requests.get(SOURCE, stream=True, timeout=(15, 75)) as r, temp.open("wb") as f:
        r.raise_for_status()
        for chunk in r.iter_content(524288):
            f.write(chunk)
            if f.tell() > 55340975:
                raise ValueError("Archive exceeded its published size.")
    if file_fingerprint(temp) != FILE_SHA:
        raise ValueError("Downloaded archive has the wrong SHA-256.")
    temp.replace(path)


def groups_for(release):
    with (release/"split_manifest.csv").open(encoding="utf-8-sig", newline="") as f:
        return {row["group_id"] for row in csv.DictReader(f)}


def candidates(archive, initial):
    import pyarrow.parquet as pq
    if file_fingerprint(archive) != FILE_SHA:
        raise ValueError("Test shard fingerprint mismatch.")
    archived = pq.ParquetFile(archive)
    prior = groups_for(initial)
    counts = Counter()
    groups = defaultdict(list)
    reservations = []
    for batch in archived.iter_batches(batch_size=24, columns=["sha256","url","label","date","html"]):
        for row in batch.to_pylist():
            label = {"phish": 1, "benign": 0}[row["label"]]
            counts["input_"+row["label"]] += 1
            try:
                safe = public_url(row["url"])
                domain = registered_domain(url_parts(safe)[2])
            except (InputError, ValueError, UnicodeError):
                counts["invalid_address_"+row["label"]] += 1
                continue
            group_id = digest(domain.encode("utf-8"))
            content_id = digest((row["html"] or "").encode("utf-8"))
            reservations.append((row["sha256"],group_id,content_id))
            if group_id in prior:
                counts["historical_group_overlap_"+row["label"]] += 1
                continue
            groups[group_id].append({"archive_id":row["sha256"], "group_id":group_id,
                                     "html_sha256":content_id, "label":label, "date":row["date"].isoformat()})
    out = RESULTS/"independent-reservations.csv"
    with out.open("w",encoding="utf-8",newline="") as f:
        w=csv.writer(f)
        w.writerow(["archive_id","group_id","html_sha256"])
        w.writerows(sorted(reservations))
    pool=[]
    for entries in groups.values():
        if len({r["label"] for r in entries}) != 1:
            counts["mixed_domain_excluded_rows"] += len(entries)
        else:
            counts["repeat_domain_rows"] += len(entries)-1
            pool.append(min(entries, key=lambda r:r["archive_id"]))
    # Keep one exact document and exclude contradictory labels on identical HTML.
    documents=defaultdict(list)
    for r in pool:
        documents[r["html_sha256"]].append(r)
    unique=[]
    for reps in documents.values():
        if len({r["label"] for r in reps}) > 1:
            counts["contradictory_document_rows"] += len(reps)
        else:
            counts["duplicate_document_rows"] += len(reps)-1
            unique.append(min(reps,key=lambda r:r["archive_id"]))
    ordered=sorted(unique,key=lambda r:r["archive_id"])
    pools=[[r for r in ordered if r["label"]==label] for label in (0,1)]
    n=min(CAP_PER_CLASS,len(pools[0]),len(pools[1]))
    counts["eligible_distinct_benign_domains"]=len(pools[0])
    counts["eligible_distinct_phish_domains"]=len(pools[1])
    return archived, pools[0][:n]+pools[1][:n], dict(counts)


def freeze(archive, initial):
    _, included, counts=candidates(archive,initial)
    frozen={"source":SOURCE,"revision":REVISION,"file":SHARD,"file_sha256":FILE_SHA,
            "historical_split_sha256":file_fingerprint(initial/"split_manifest.csv"),
            "selection":"Public HTTP(S) input accepted by the scanner. Exclude all primary historical domain groups. Drop mixed-label domains and mixed-label exact documents. Keep smallest archive ID per domain and document, then smallest equal count per class, capped at 300 per class, before applying the payload limit. No model predictions used.", "counts":counts,"rows":included}
    json_file(RESULTS/"independent-cohort.json",frozen)
    print("Frozen",len(included),"one-domain records. Counts:",counts)


def prepare(archive, output):
    import pyarrow.parquet as pq
    if file_fingerprint(archive)!=FILE_SHA:
        raise ValueError("Test shard fingerprint mismatch.")
    splitfile=RESULTS/"independent-cohort.json"
    selection=json.loads(splitfile.read_text(encoding="utf-8"))
    chosen={r["archive_id"]:r for r in selection["rows"]}
    out=[]
    for batch in pq.ParquetFile(archive).iter_batches(batch_size=18,columns=["sha256","url","html"]):
        for row in batch.to_pylist():
            if row["sha256"] not in chosen:
                continue
            r=dict(chosen[row["sha256"]])
            safe=public_url(row["url"])
            raw=row["html"] or ""
            b=raw.encode("utf-8")
            if digest(b)!=r["html_sha256"]:
                raise ValueError("Archive document changed after selection.")
            r["utf8_bytes"]=len(b)
            r["url_fields"]=lexical(safe)
            r["url_fields"].pop("_url_buckets", None)
            if not raw:
                r["status"]="empty_html"
            elif len(b)>MAX_BYTES:
                r["status"]="exceeds_live_byte_limit"
            else:
                try:
                    r["page_fields"]=page_fields(raw,safe)
                    r["page_fields"]["domain_age"]=None
                    # Keep the independently trained UCI 967 feature definitions separate.
                    soup=BeautifulSoup(raw,"html.parser")
                    r["page_fields"].update(
                        uci_images=len(soup.find_all("img")), uci_scripts=len(soup.find_all("script")),
                        uci_frames=len(soup.find_all("iframe")),
                        uci_password=int(any((item.get("type") or "").lower()=="password"
                                             for item in soup.find_all("input"))),
                        uci_title=int(bool(soup.title and soup.title.get_text(strip=True))),
                    )
                    r["status"]="complete"
                except (Unavailable,InputError,ValueError,UnicodeError,RecursionError):
                    r["status"]="unusable_page"
            out.append(r)
    if len(out)!=len(chosen):
        raise ValueError("One or more frozen archive records are missing.")
    out.sort(key=lambda r:r["archive_id"])
    details={"dataset":SOURCE,"source_license":"CC BY 4.0, PhreshPhish, Dalton et al.",
             "cohort_sha256":file_fingerprint(splitfile),"body_limit":MAX_BYTES,
             "extractor_sha256":file_fingerprint(HERE.parent/"app"/"collector.py"),
             "engine_sha256":file_fingerprint(HERE.parent/"ml"/"engine.py"),"rows":out}
    output.parent.mkdir(parents=True,exist_ok=True)
    output.write_bytes(gzip.compress(json.dumps(details,allow_nan=False,separators=(",",":")).encode(),mtime=0))
    print("Prepared observed features for",len(out),"records.",dict(Counter(r["status"] for r in out)))


def wilson(k,n):
    if n==0:
        return None
    z=NormalDist().inv_cdf(.975); p=k/n
    base=1+z*z/n
    mid=(p+z*z/(2*n))/base
    half=z*((p*(1-p)/n+z*z/(4*n*n))**.5)/base
    return [max(0,mid-half),min(1,mid+half)]


def ratio(k,n):
    return {"estimate":k/n if n else None, "numerator": k, "denominator": n, "ci95_wilson":wilson(k,n)}


def binary_metrics(rows):
    y=np.array([r["label"] for r in rows]); call=np.array([r["predicted"] for r in rows])
    scores=np.array([r["risk_score"] for r in rows])
    tn=int(((y==0)&(call==0)).sum()); fp=int(((y==0)&(call==1)).sum())
    fn=int(((y==1)&(call==0)).sum()); tp=int(((y==1)&(call==1)).sum())
    return {"confusion":{"tn":tn,"fp":fp,"fn":fn,"tp":tp}, "accuracy":ratio(tn+tp,len(y)),
            "recall":ratio(tp,tp+fn),"false_positive_rate":ratio(fp,tn+fp),"precision":ratio(tp,tp+fp),
            "f1":2*tp/(2*tp+fp+fn) if 2*tp+fp+fn else None,
            "roc_auc":float(roc_auc_score(y,scores)) if len(set(y))==2 else None}


def paired_delta(reference, candidate):
    a={r["archive_id"]:r for r in reference}; b={r["archive_id"]:r for r in candidate}
    ids=sorted(a.keys() & b.keys())
    labels=np.array([a[k]["label"] for k in ids])
    base=np.array([r["predicted"]==r["label"] for r in (a[k] for k in ids)])
    after=np.array([r["predicted"]==r["label"] for r in (b[k] for k in ids)])
    gain=int(np.sum(~base & after)); loss=int(np.sum(base & ~after))
    delta=after.astype(float)-base.astype(float)
    rng=np.random.default_rng(SEED)
    samples=np.zeros(N_BOOT)
    for cl in (0,1):
        stratum=delta[labels==cl]
        if len(stratum):
            samples+=rng.choice(stratum,size=(N_BOOT,len(stratum)),replace=True).sum(axis=1)
    return {"paired_rows":len(ids), "corrections":gain,"regressions":loss,
            "accuracy_delta":float(np.mean(delta)),
            "paired_stratified_bootstrap_ci95":np.quantile(samples/len(ids),[.025,.975]).tolist(),
            "bootstrap_reps":N_BOOT,"seed":SEED,
            "exact_mcnemar_p":float(binomtest(gain,gain+loss,.5).pvalue) if gain+loss else 1.0}


def archive_sketches(archive, eligible):
    import pyarrow.parquet as pq
    if file_fingerprint(archive) != FILE_SHA:
        raise ValueError("Test shard fingerprint mismatch.")
    wanted={r["archive_id"]:r["group_id"] for r in eligible}
    result={}
    for batch in pq.ParquetFile(archive).iter_batches(batch_size=64,columns=["sha256","url"]):
        for row in batch.to_pylist():
            record=row["sha256"]
            if record not in wanted:
                continue
            safe=public_url(row["url"])
            if digest(registered_domain(url_parts(safe)[2]).encode("utf-8"))!=wanted[record]:
                raise ValueError("Archive URL group does not match the frozen cohort.")
            result[record]=lexical(safe)["_url_buckets"]
    if result.keys()!=wanted.keys():
        raise ValueError("Missing archive URLs for enhanced scoring.")
    return result


def evaluate(features, releases, out, predictions_file, archive):
    data=json.loads(gzip.decompress(features.read_bytes()))
    rows=data["rows"]
    if data["cohort_sha256"]!=file_fingerprint(RESULTS/"independent-cohort.json"):
        raise ValueError("Feature rows do not match the saved cohort.")
    cohorts={r["group_id"] for r in rows}
    eligible=[r for r in rows if r["status"]=="complete"]
    if len(cohorts)!=len(rows):
        raise ValueError("Unexpected repeated registrable domain.")
    detail=[]; by_release={}; metrics={}; sketches=None
    for path in releases:
        uci_bundle = (path/"challenger.joblib").is_file()
        if uci_bundle:
            with gzip.open(path/"split.csv.gz","rt",encoding="utf-8",newline="") as f:
                developed={r["group_id"] for r in csv.DictReader(f)}
            model=joblib.load(path/"challenger.joblib")
            model_digest=file_fingerprint(path/"challenger.joblib")
        else:
            developed=groups_for(path)
            model=load_release(path)
            model_digest=file_fingerprint(path/"model.joblib")
        if developed & cohorts:
            raise ValueError(f"Reserved external domains overlap with {path.name} model development.")
        predictions=[]
        if uci_bundle:
            X=np.asarray([[{**r["url_fields"],**r["page_fields"]}[key] for key in model["features"]]
                          for r in eligible],dtype=float)
            scores=model["model"].predict_proba(X)[:,list(model["model"].classes_).index(1)]
            threshold=float(model["threshold"])
            outcomes=[{"verdict":"Phishing" if s>=threshold else "Legitimate",
                       "threshold":threshold,"risk_score":float(s)} for s in scores]
        else:
            uses_sketch=bool(model["models"]["combined"].get("text_branch"))
            if uses_sketch and sketches is None:
                sketches=archive_sketches(archive,eligible)
            outcomes=[]
            for r in eligible:
                fields={**r["url_fields"],**r["page_fields"]}
                if uses_sketch:
                    fields["_url_buckets"]=sketches[r["archive_id"]]
                outcomes.append(predict(model,fields,arm="combined"))
        for r,result in zip(eligible,outcomes):
            predictions.append({"release":path.name,"archive_id":r["archive_id"],"label":r["label"],
                "predicted":int(result["verdict"]=="Phishing"),"risk_score":result["risk_score"],
                "threshold":result["threshold"]})
        detail.extend(predictions);by_release[path.name]=predictions
        metrics[path.name]={"model_sha256":model_digest,"group_intersection":0,
            "frozen_threshold":predictions[0]["threshold"],"metrics":binary_metrics(predictions),
            "warnings_per_all_phishing":ratio(sum(r["predicted"]==r["label"]==1 for r in predictions),
                                              sum(r["label"]==1 for r in rows))}
    pairs={f"{a.name}_to_{b.name}":paired_delta(by_release[a.name],by_release[b.name])
           for a,b in combinations(releases,2)}
    summary={"source":SOURCE, "source_license":"CC BY 4.0, Dalton et al., PhreshPhish",
             "sampling":"One reserved official PhreshPhish test shard. Balanced subset, one example per unseen domain.",
             "feature_snapshot_sha256":file_fingerprint(features), "cohort_sha256":data["cohort_sha256"],
             "class_counts":dict(Counter(str(r["label"]) for r in rows)),
             "eligible":len(rows),"assessed":len(eligible),"coverage":ratio(len(eligible),len(rows)),
             "coverage_by_class":{str(c):ratio(sum(r["label"]==c for r in eligible),sum(r["label"]==c for r in rows)) for c in (0,1)},
             "observation_dates":[min(r["date"] for r in rows),max(r["date"] for r in rows)],
             "outcomes":dict(Counter(r["status"] for r in rows)), "releases":metrics,
             "paired_comparisons":pairs,"limitations":[
                 "Single published test shard and an artificial equal per-class starting distribution.",
                 "URL and archived HTML are observed. Domain registration, current DNS, redirects and network latency are unavailable. Missing values pass through the trained imputer.",
                 "The archived HTML is a serialized page snapshot. Its UTF-8 byte length approximates the live HTTP body limit and the recorded URL provides the base URL.",
                 "Classification metrics and intervals condition on successfully assessed pages. Coverage is reported against all selected domains.",
                 "Wilson intervals describe sample uncertainty; they do not quantify shifts across time or data sources."]}
    json_file(out,summary)
    with predictions_file.open("w",encoding="utf-8",newline="") as f:
        writer=csv.DictWriter(f,fieldnames=["release","archive_id","label","predicted","risk_score","threshold"])
        writer.writeheader();writer.writerows(detail)
    print("Frozen external assessment",len(eligible),"/",len(rows), "complete")
    for name,res in metrics.items():
        print(name,res["metrics"]["accuracy"],res["metrics"]["confusion"])


if __name__=="__main__":
    cli=argparse.ArgumentParser(description=__doc__)
    subs=cli.add_subparsers(required=True,dest="action")
    for label in ("fetch","freeze","prepare"):
        sub=subs.add_parser(label)
        sub.add_argument("--archive",type=Path,default=ARCHIVE)
        if label=="freeze":
            sub.add_argument("--initial",type=Path,default=HERE.parent/"models"/"initial")
        if label=="prepare": sub.add_argument("--out",type=Path,default=FEATURES)
    score=subs.add_parser("evaluate")
    score.add_argument("--features",type=Path,default=FEATURES)
    score.add_argument("--archive",type=Path,default=ARCHIVE)
    score.add_argument("--releases",type=Path,nargs="+",required=True)
    score.add_argument("--out",type=Path,default=RESULTS/"independent-comparison.json")
    score.add_argument("--predictions",type=Path,default=RESULTS/"independent-predictions.csv")
    args=cli.parse_args()
    if args.action=="fetch":fetch(args.archive)
    elif args.action=="freeze":freeze(args.archive,args.initial)
    elif args.action=="prepare":prepare(args.archive,args.out)
    else:evaluate(args.features,args.releases,args.out,args.predictions,args.archive)
