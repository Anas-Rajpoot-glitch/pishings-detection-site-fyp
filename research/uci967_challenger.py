"""Fit a portable comparison model on UCI 967; freeze it before scoring other archives."""
import argparse
import csv
import gzip
import hashlib
import io
import json
import zipfile
from collections import Counter
from pathlib import Path

import joblib
import numpy as np
from sklearn.ensemble import ExtraTreesClassifier
from sklearn.metrics import confusion_matrix, roc_auc_score
from sklearn.model_selection import GroupShuffleSplit
from xgboost import XGBClassifier

from ml.engine import lexical, registered_domain, url_parts

ROOT=Path(__file__).resolve().parents[1]
WORK=ROOT/"research"
# Stable fields supported by the historical and live lexical extractor.
URL=("url_length","host_length","host_dots","url_dots","hyphens","https","is_ip",
     "path_length","path_segments","query_length","query_keys","digit_fraction",
     "host_digit_fraction","percent_count","underscore_count","equals_count",
     "ampersand_count","at_count","host_entropy","longest_word","mean_word_length",
     "host_punycode","host_has_www","subdomain_depth","sensitive_words")
PAGE={"uci_images":"NoOfImage","uci_scripts":"NoOfJS","uci_frames":"NoOfiFrame",
      "uci_password":"HasPasswordField","uci_title":"HasTitle"}
NAMES=list(URL)+list(PAGE)

def sha(text):
    return hashlib.sha256(text.encode()).hexdigest()

def metrics(y,p,cut):
    tn,fp,fn,tp=map(int,confusion_matrix(y,p>=cut,labels=[0,1]).ravel())
    return dict(n=len(y),accuracy=(tp+tn)/len(y),recall=tp/(tp+fn),fpr=fp/(tn+fp),
                roc_auc=float(roc_auc_score(y,p)),tn=tn,fp=fp,fn=fn,tp=tp)

def load(zip_path):
    reservations=set()
    for fname in (WORK/"results/independent-reservations.csv", ROOT/"models/initial/split_manifest.csv"):
        with fname.open(encoding="utf-8-sig") as handle:
            reservations.update(row["group_id"] for row in csv.DictReader(handle))
    # One hash-selected observation per domain so a prolific domain cannot dominate the score.
    bygroup={};counts=Counter()
    with zipfile.ZipFile(zip_path) as archive:
        member=next(m for m in archive.namelist() if m.lower().endswith(".csv"))
        with io.TextIOWrapper(archive.open(member),encoding="utf-8-sig") as f:
            for row in csv.DictReader(f):
                counts["source"]+=1
                try:
                    raw,_,host,canonical=url_parts(row["URL"])
                    group=sha(registered_domain(host)); rid=sha(canonical)
                except (ValueError,UnicodeError):
                    counts["invalid"]+=1;continue
                if group in reservations:
                    counts["protected_domain"]+=1;continue
                if group in bygroup and bygroup[group][0] <= rid:continue
                label={"0":1,"1":0}[row["label"]]
                lex=lexical(raw)
                values=[lex[k] for k in URL]+[float(row[k]) for k in PAGE.values()]
                bygroup[group]=(rid,label,values)
    groups=sorted(bygroup)
    return np.array([bygroup[g][2] for g in groups]),np.array([bygroup[g][1] for g in groups]),np.array(groups),counts

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--data",type=Path,default=WORK/"data/uci-967.zip")
    parser.add_argument("--out",type=Path,default=WORK/"results/uci967")
    args=parser.parse_args()
    X,y,groups,counts=load(args.data)
    dev,test=next(GroupShuffleSplit(n_splits=1,test_size=.15,random_state=1507).split(X,groups=groups))
    a,b=next(GroupShuffleSplit(n_splits=1,test_size=.15/.85,random_state=1508).split(dev,groups=groups[dev]))
    train,val=dev[a],dev[b]
    assert not(set(groups[train])&set(groups[val]) or set(groups[dev])&set(groups[test]))
    candidates={
      "XGBoost":XGBClassifier(n_estimators=260,max_depth=6,learning_rate=.08,subsample=.9,colsample_bytree=.9,n_jobs=2,random_state=44),
      "Extra Trees":ExtraTreesClassifier(n_estimators=100,min_samples_leaf=2,max_depth=24,n_jobs=2,random_state=44)}
    args.out.mkdir(parents=True,exist_ok=False)
    log={};best=None
    for name,clf in candidates.items():
        clf.fit(X[train],y[train])
        scores=clf.predict_proba(X[val])[:,1]
        options=[(metrics(y[val],scores,t),float(t)) for t in np.linspace(.1,.9,81)]
        m,t=max(options,key=lambda z:(z[0]["accuracy"],-z[0]["fpr"]))
        log[name]={**m,"threshold":t}
        if best is None or (m["accuracy"],-m["fpr"])>best[0]:
            best=((m["accuracy"],-m["fpr"]),name,clf,t)
    _,name,model,cut=best
    joblib.dump({"model":model,"features":NAMES,"threshold":cut},args.out/"challenger.joblib",compress=3)
    score=model.predict_proba(X[test])[:,1]
    stats={"source":"UCI PhiUSIIL 967","source_sha256":hashlib.sha256(args.data.read_bytes()).hexdigest(),
         "excluded":dict(counts),"split":{k:len(v) for k,v in (("train",train),("validation",val),("test",test))},
         "validation":log,"algorithm":name,"threshold":cut,"test":metrics(y[test],score,cut)}
    (args.out/"metrics.json").write_text(json.dumps(stats,indent=2))
    with gzip.open(args.out/"split.csv.gz","wt",newline="",encoding="utf-8") as f:
        w=csv.writer(f);w.writerow(["group_id","split","label"])
        for k,idx in (("train",train),("validation",val),("test",test)):
            w.writerows((groups[i],k,int(y[i])) for i in idx)
    print(json.dumps(stats))
if __name__=="__main__":main()
