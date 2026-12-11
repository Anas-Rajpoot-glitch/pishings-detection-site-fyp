"""Collect a small, dated URL-only evaluation from fixed public source files.

This academic evaluation reads the listed sources only. Website addresses in those files
are never opened. Restricted source data and per-row predictions are not exported.
"""
import argparse
import csv
from datetime import datetime, timezone
import hashlib
from html.parser import HTMLParser
import io
import json
from pathlib import Path
import re
from tempfile import TemporaryDirectory
from urllib.request import Request, urlopen

from ml.engine import SCHEMA_VERSION, registered_domain, url_parts
from .intake import HERE, import_snapshot, merge_snapshots, temporal, write

TRANCO = "https://tranco-list.eu"
USA = "https://www.usa.gov/agency-index"
GITHUB = "https://api.github.com/repos/"
RAW = "https://raw.githubusercontent.com/"
LIMIT = 15_000_000


def get(url):
    request = Request(url, headers={"User-Agent": "LinkSentry-Academic-Dataset-Evaluation/1.0"})
    with urlopen(request, timeout=25) as response:
        data = response.read(LIMIT + 1)
        if len(data) > LIMIT:
            raise ValueError("Source exceeds the evaluation download cap.")
        return data


def public_snapshot(repo, file):
    # Pin the public revision so a later researcher can identify the same feed.
    commits = json.loads(get(GITHUB + repo + "/commits?path=" + file + "&per_page=1"))
    revision = commits[0]["sha"]
    if not re.fullmatch("[0-9a-f]{40}", revision):
        raise ValueError("Unexpected public revision.")
    source_url = RAW + repo + "/" + revision + "/" + file
    return get(source_url), {"source":source_url, "commit_time": commits[0]["commit"]["committer"]["date"]}


class DirectoryLinks(HTMLParser):
    """Accept only the fields USA.gov designates as an agency's official website."""
    def __init__(self):
        super().__init__()
        self.in_website = False
        self.urls = []

    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)
        if tag == "p":
            self.in_website = "field--name-field-website" in attrs.get("class", "").split()
        if tag == "a" and self.in_website and attrs.get("href", "").startswith("https://"):
            self.urls.append(attrs["href"])

    def handle_endtag(self, tag):
        if tag == "p":
            self.in_website = False


def collect(work):
    rank_id = get(TRANCO + "/top-1m-id").decode().strip()
    if not re.fullmatch("[A-Za-z0-9]+", rank_id):
        raise ValueError("Unexpected Tranco list ID.")
    rank_bytes = get(TRANCO + "/top-1m.csv.zip")
    if get(TRANCO + "/top-1m-id").decode().strip() != rank_id:
        raise ValueError("The Tranco list changed during collection. Retry.")
    (work/"tranco.zip").write_bytes(rank_bytes)
    phish_bytes, feed = public_snapshot("openphish/public_feed", "feed.txt")
    registry_bytes, registry = public_snapshot("cisagov/dotgov-data", "current-full.csv")
    (work/"openphish.txt").write_bytes(phish_bytes)
    reg = {r["Domain name"].strip().lower() for r in csv.DictReader(io.StringIO(registry_bytes.decode("utf-8-sig")))}
    directories, official_urls = {}, {}
    for suffix in ["", "/b", "/c", "/d", "/e", "/f"]:
        page = USA + suffix
        raw = get(page)
        reader = DirectoryLinks()
        reader.feed(raw.decode("utf-8"))
        directories[page] = hashlib.sha256(raw).hexdigest()
        for u in reader.urls:
            try:
                _, _, host, canonical = url_parts(u)
            except (ValueError, UnicodeError):
                continue
            if registered_domain(host) in reg:
                official_urls[canonical] = page

    checked = datetime.now(timezone.utc).isoformat(timespec="seconds")
    with (work/"reviews.csv").open("w", encoding="utf-8", newline="") as output:
        writer = csv.writer(output)
        writer.writerow(["url","decision","reviewer","reviewed_at","evidence_ref"])
        for url, page in sorted(official_urls.items()):
            writer.writerow([url,"legitimate","USAGov directory + CISA registry cross-check",checked,page])
    phish = import_snapshot("openphish",work/"openphish.txt",checked)
    legit = import_snapshot("tranco",work/"tranco.zip",checked,work/"reviews.csv")
    phish_path, legit_path = work/"phish.json", work/"legitimate.json"
    write(phish_path,phish)
    write(legit_path,legit)
    combined, audit = merge_snapshots([phish_path,legit_path])
    return combined, {
        "collected_at": checked, "openphish": {**phish["manifest"], "snapshot_url":feed["source"],
                                               "commit_time":feed["commit_time"], "counts":phish["counts"]},
        "tranco": {**legit["manifest"],"permanent_list":TRANCO+"/list/"+rank_id,
                   "list_id":rank_id, "counts":legit["counts"]},
        "cisa_registry": {**registry, "sha256":hashlib.sha256(registry_bytes).hexdigest()},
        "usagov_directory_sha256":directories, "merge":audit,
    }


def sample(records, release, cap):
    if cap < 1:
        raise ValueError("The per-class sample limit must be positive.")
    with (release/"split_manifest.csv").open(encoding="utf-8-sig", newline="") as file:
        seen = {r["group_id"] for r in csv.DictReader(file)}
    by_domain = {}
    overlap = 0
    for record in sorted(records, key=lambda r:r["record_id"]):
        group = record["group_id"]
        if group in seen:
            overlap += 1
            continue
        by_domain.setdefault(group, []).append(record)
    pools = [[],[]]
    ambiguous = 0
    for data in by_domain.values():
        if len({r["label"] for r in data}) == 1:
            pools[data[0]["label"]].append(data[0])
        else:
            ambiguous += 1
    room = [len(pool) for pool in pools]
    n = min(cap, *room)
    if n < 1:
        raise ValueError("Both classes need an eligible new domain.")
    return pools[0][:n] + pools[1][:n], {"source_observations":len(records), "older_domain_overlap_rows":overlap,
                                         "mixed_label_new_domains":ambiguous,"eligible_new_domains_by_class":room,
                                         "requested_maximum_per_class":cap, "selected_per_class":n}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--release", type=Path, default=HERE.parent/"models"/"initial")
    parser.add_argument("--out", type=Path, default=HERE/"results"/"temporal.json")
    parser.add_argument("--limit-per-class", type=int, default=40)
    args = parser.parse_args()
    with TemporaryDirectory() as folder:
        records, provenance = collect(Path(folder))
        chosen, balance = sample(records, args.release, args.limit_per_class)
        report = temporal(chosen, args.release, "2020-06-01T00:00:00Z")
    report.pop("predictions")
    report["provenance"] = provenance
    report["sampling"] = balance
    report["scope"] = (
        "URL-only held-out research arm, using frozen settings. One record per disjoint domain, "
        "limited to the same count per class. Legitimate labels are exact official US agency URLs "
        "cross-checked against the CISA registry and the Tranco ranking. Phishing labels reflect "
        "OpenPhish community-feed snapshot membership. Source and class are correlated. "
        "The sample is a dated pilot, not an estimate of everyday web performance."
    )
    write(args.out, report)
    print("Measured URL-only temporal pilot:",report["metrics"])
    print("Wrote the aggregate report to",args.out)


if __name__ == "__main__":
    main()
