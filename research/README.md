# Evaluation and project plan

Run commands in the project root. The initial and enhanced release directories each contain a model and its domain manifest. The editable **LinkSentry Work Plan.xlsx** contains the nine proposal phases, both owners, expected outputs, status controls and the 30-week Gantt. Edit week numbers and status on the Work packages tab to update the chart. Its planned workload is 600 hours per student.

## Evidence from this build

| Study | Population and design | Result |
|---|---|---|
| Application candidate comparison | Five classifiers, each with address-only and combined inputs. The models share the frozen domain splits. The selected models, thresholds and held-out confusion matrices are in ../models/initial/metrics.json and model-card.md. | Use the model card to report the application accuracy. |
| UCI Phishing Websites | The historical 30-feature data table has no URL or date. Grouping identical numeric profiles kept duplicate profiles out of the other split. Independent Random Forest benchmark, 2,222 test rows. | Accuracy 96.17%, phishing recall 94.96%, false-positive rate 2.91%. The matrix contains 1,233 TN, 37 FP, 48 FN and 904 TP. See results/uci.json. |
| New-domain temporal pilot | The frozen address-only arm scored 80 distinct, historically unseen domains. Labels came from the December 9, 2026 OpenPhish snapshot and independently checked legitimate pages. Forty records per class were selected without using model scores. | Accuracy 78.75%, recall 57.50%. Of the 40 phishing records, 23 were warned about and 17 were missed. All 40 legitimate records were assessed as legitimate. See results/temporal.json. |
| External archived pages | Three frozen models assessed the same URLs and HTML from 378 unseen domains in PhreshPhish. The initial reservation included 538 domains. | Accuracy was 70.37% for the initial release, 73.28% for enhanced and 61.11% for the UCI 967 challenger. The enhanced model made fewer false alarms and missed eight more phishing pages. |

The temporal inputs consist of URL text features collected after the May 2020 primary benchmark. Page snapshots and historical registration evidence for those new addresses were unavailable for a paired combined-mode comparison. The narrowed legitimate sample is entirely US government websites. The source and the label therefore correlate. Measurements from this pilot describe the sample only.

## How the models performed on independent archived webpages

We selected 269 legitimate and 269 phishing domains from the first official PhreshPhish test shard before opening any predictions. The archive dates span September 8 to December 15, 2025. Every selected registrable domain was absent from the training, validation and historical test splits of all three models. The original labels and HTML come from the dataset authors, Thomas Dalton and colleagues. The license is CC BY 4.0. [Dataset and usage notes](https://huggingface.co/datasets/phreshphish/phreshphish), [research paper](https://arxiv.org/abs/2507.10854).

Of 538 reserved domains, 378 pages fit the original evaluation’s 262,144-byte limit for HTML evidence. That covered 147 of 269 legitimate pages (54.65%) and 231 of 269 phishing pages (85.87%). The remaining 160 pages exceeded the limit. The table measures combined-model decisions on the same 378 pages. For the enhanced release, 160 of all 269 reserved phishing pages received a phishing verdict in this combined-mode test (59.48%).

| Frozen model | Accuracy (95% Wilson interval) | Phishing caught | False alarms on legitimate pages | Precision | ROC AUC |
|---|---:|---:|---:|---:|---:|
| Initial application release | 70.37% (65.58–74.75%) | 168/231 (72.73%) | 49/147 (33.33%) | 77.42% | 0.733 |
| Enhanced application release | 73.28% (68.60–77.49%) | 160/231 (69.26%) | 30/147 (20.41%) | 84.21% | 0.796 |
| UCI 967 research challenger | 61.11% (56.11–65.89%) | 231/231 (100%) | 147/147 (100%) | 61.11% | 0.714 |

The enhanced model corrected 31 initial decisions and introduced 20 errors. Its accuracy difference was +2.91 percentage points, with a paired class-stratified bootstrap 95% interval of −0.53 to +6.35 points and an exact two-sided McNemar p-value of 0.161. This sample supports a lower observed false-alarm rate and leaves uncertainty about the overall accuracy gain. UCI 967 classified every assessed page as phishing at its frozen threshold despite 99.97% accuracy on its own held-out data.

The archive has no historical domain-registration records, live redirect chain or DNS outcomes for this evaluation. We applied the application parser to the archived document using its recorded URL as the base and left unavailable values missing. The UTF-8 length of the archived HTML approximates an HTTP response size. Domain diversity, page sizes, labels and the equal starting class counts are features of this one shard. Live traffic can have a very different proportion of phishing, changing precision and overall accuracy.

### Reproduce the comparison

Run these commands in the project root. The optional PyArrow dependency reads the publisher's Parquet archive. Only `fetch` needs a network connection. It downloads the 55.3 MB pinned archive from Hugging Face and verifies its SHA-256. Every subsequent step works offline, including character-based inference.

~~~powershell
$py = ".\.venv\Scripts\python.exe"
& $py -m pip install pyarrow==26.0.1
& $py -m research.independent fetch
& $py -m research.independent freeze
& $py -m research.independent prepare
& $py -m research.independent evaluate --releases models/initial models/enhanced research/results/uci967
& $py -m unittest research.test_independent research.test_intake
~~~

`freeze` rejects unsupported addresses and domains present in the initial historical manifest. It excludes mixed-label domains, retains one record per domain, checks for conflicting and duplicate exact documents, and chooses an equal class count ordered by the publisher's archive ID. The script chooses the cohort before checking page size. Each `group_id` is the SHA-256 hex digest of the UTF-8 normalized registrable domain from the application's offline suffix list. `evaluate` checks every model's domain manifest against the whole reserved cohort.

| Evidence in `research/results` | What it contains |
|---|---|
| `independent-reservations.csv` | Archive ID, hashed registrable domain and HTML SHA-256 for all 988 acceptable input URLs, including 791 distinct domains. Use this file to exclude external groups before fitting future candidates. |
| `independent-cohort.json` | Frozen selection rules, exclusion counts, archive revision, source digest and the 538 domain records with label and observation date. |
| `independent-features.json.gz` | Numeric URL and available page measurements, payload sizes and coverage status. Domain names, raw HTML and URL character sketches are omitted. Enhanced inference regenerates sketches in memory from the pinned archive. |
| `independent-comparison.json` | Frozen model hashes and thresholds, all per-model counts and rates, coverage by class, paired differences, confidence intervals and assumptions. |
| `independent-predictions.csv` | One row per assessed archive ID and model, with label, binary prediction, score and threshold. Class 1 means phishing. |

Future retraining and threshold changes should use separate development records. Assess the next iteration on a fresh, independently reserved cohort.

## Run the UCI benchmark

To replay the current 1 MiB collection rule and URL-only fallback on the frozen 538-domain archive, run `python -m research.scan_modes` from the project root. The replay requires PyArrow and the verified archive. It uses the same release thresholds, matches each page and domain fingerprint, and records counts for both modes. [Current scan-mode results](results/scan-modes.json)

The separate PhiUSIIL experiment uses the original archive at `data/uci-967.zip`. Arvind Prasad and Shalini Chandra published this 2024 dataset under CC BY 4.0. The training script reverses the source label convention to make phishing the positive class, excludes protected domains and retains one observation per remaining domain. The source archive SHA-256 is `0a639fd03aea6308c5b1c10c92aa23c2ce1505447a9137271865cd0badc9a59a`. [UCI PhiUSIIL dataset](https://archive.ics.uci.edu/dataset/967/phiusiil+phishing+url+dataset) · [License](https://creativecommons.org/licenses/by/4.0/)

~~~powershell
.\.venv\Scripts\python.exe -m research.uci
~~~

The bundled zip is the unmodified UCI dataset by Rami Mohammad and Lee McCluskey, licensed under [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/). Only Training Dataset.arff is read. The script verifies the published-archive copy's SHA-256 before fitting the classifier. Source: [UCI Phishing Websites, DOI 10.24432/C51W2X](https://archive.ics.uci.edu/dataset/327/phishing+websites).

## Prepare new labeled snapshots

Keep inputs in a local research folder. Obtain the PhishTank verified CSV and the OpenPhish Community text file from their respective provider pages, following their access limits and reuse terms. The Tranco CSV supplies ranked candidates. For each accepted legitimate page, keep independent evidence for that exact URL, record who reviewed it and when, and save the Tranco list ID. [PhishTank](https://phishtank.org/developer_info.php), [OpenPhish](https://openphish.com/phishing_feeds.html), [OpenPhish terms](https://openphish.com/terms.html), [Tranco](https://tranco-list.eu/).

A legitimate review CSV uses these headers:

~~~text
url,decision,reviewer,reviewed_at,evidence_ref
~~~

Set decision to legitimate after verification. Use a UTC timestamp with an explicit offset. In the following commands, replace the example timestamps with the actual times of collection, and use your own snapshot filenames. Each observation stores a source, source ID, provenance, timestamp, hashed URL and registered-domain IDs, label and lexical feature values. The importer processes addresses as strings.

~~~powershell
$py = ".\.venv\Scripts\python.exe"
& $py -m research.intake import --source phishtank --data snapshots/verified.csv.bz2 --collected-at 2026-12-09T13:00:00Z --out private/phishtank.json
& $py -m research.intake import --source openphish --data snapshots/feed.txt --collected-at 2026-12-09T13:00:00Z --out private/openphish.json
& $py -m research.intake import --source tranco --data snapshots/ranking.zip --reviews snapshots/reviews.csv --collected-at 2026-12-09T13:00:00Z --out private/tranco.json
~~~

PhishTank records require a positive verification flag and their provider verification time. For an OpenPhish text snapshot, the observation time is its collection time. Tranco records require both rank membership and affirmative independent review. Their observation time is the dated review. A timestamp with an unknown timezone is rejected. A snapshot stores its content hash and import counts.

Use one set of snapshots to enrich training. Use separately collected snapshots for the temporal check. The merge quarantines contradictory labels attached to the same canonical address, retains source provenance from repeated observations and reports the exclusions. The training code admits reviewed examples only after its reserved-domain checks.

~~~powershell
& $py -m research.intake export --input private/phishtank.json private/tranco.json --out private/training-reviews.json
& $py -m ml.train --output candidate-research --reviewed private/training-reviews.json
& $py -m research.intake temporal --input private/later-phishing.json private/later-legitimate.json --release models/initial --since 2020-06-01T00:00:00Z --out private/later-results.json
~~~

The final command rejects overlap with every domain in that release's training, validation and test sets, applies its saved URL-only threshold, and preserves per-record predictions privately. Review the class counts. A single-class input cannot estimate both sensitivity and specificity. Unknown outcomes remain null where the denominator is zero. Manual candidates require administrator review and release approval before use by the running application.

## Repeat a dated pilot

~~~powershell
& $py -m research.collect_temporal --release models/initial --out private/new-temporal-result.json
~~~

This opt-in research command downloads fixed public data sources. It gets one OpenPhish Community snapshot, the published Tranco list, the CISA .gov registry, and the official website links that USA.gov identifies in the first six alphabetical directory pages. Candidate legitimate URLs must have a registry-owned domain and appear in Tranco. It never follows the URLs in those records. The script reserves one example per new domain, excludes mixed-label domains, sorts by a deterministic address hash, and takes equal class counts up to the requested limit. Source files are temporary. The retained public output contains aggregate metrics, collection dates and source fingerprints. Provider membership establishes the phishing label. It does not establish when a site first appeared.

The saved pilot includes the source snapshot hashes, exact list ID, registry revision and directory fingerprints. The live sources change, so a later run can produce different counts. The PhishTank publisher returned HTTP 429 during the dated pilot; PhishTank was left out of this measurement. Its offline verified-CSV importer is covered by the fixture test.
