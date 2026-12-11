m = meta("models/enhanced/metrics.json")
old = meta("models/initial/metrics.json")
external = meta("research/results/independent-comparison.json")

start("Build sequence","Implement the detector in six stages","The repository is a working implementation. To recreate it, build the following stages in order. Each stage has a small check you can run before depending on its output.")
table(["Stage and source","Implementation and first check"],[
("1 · Normalize inputs<br/>app/network.py, ml/engine.py","Parse a public HTTP(S) URL, normalize the hostname, remove the fragment and compute the registrable domain. Verify that two subdomains of the same site get the same group ID."),
("2 · Prepare data<br/>ml/data.py","Load the label and original URL. Map the archived fields to a versioned schema. Store a canonical record ID and group ID. Confirm that the train, validation and test group sets have empty intersections."),
("3 · Train and package<br/>ml/train.py, ml/ensemble.py","Fit each classifier, calibrate it and choose its threshold. Save the primary model, five numeric comparators, manifest and metric files. Load them in a fresh process and score a fixture."),
("4 · Collect and score<br/>app/collector.py, app/service.py","Read bounded static HTML from a permitted address. Transform it using the saved feature order and score the matching address-only or combined classifier. Compare scores on identical offline and serving features."),
("5 · Build the clients<br/>web/, extension/","Create a scan form, result and comparison table. Connect session, history and review routes. In the extension, request the same verdict and open the packaged warning page on a phishing decision."),
("6 · Release and test<br/>tests/, research/, manage.py","Start with a temporary database, exercise both roles, train a candidate and roll back. Exercise the running server with a public example page, then test automatic warnings in each browser.")
],[.32,.68])
end("Smoke test after installation: submit a public page and expand Compare model predictions. Each row should contain a classifier, its verdict and a confidence value derived from this scan.")

start("Dataset sources","Get the data and keep its provenance","The application trains on a fixed historical CSV. A separate archive supplies a later test with actual HTML. Each source plays a different role.")
table(["Source","How to use it"],[
("Main training CSV","Use data/benchmark/dataset_hannousse_mirror.csv for the packaged release. For the versioned original, download dataset_B_05_2020.csv from "+link("Mendeley Data","https://data.mendeley.com/datasets/c2gw7fy2j4/3")+". Check the hash in DATA-SOURCE.txt and pass the file with --csv."),
("External HTML test","The "+link("PhreshPhish archive","https://huggingface.co/datasets/phreshphish/phreshphish")+" supplies frozen page URLs, HTML, labels and dates. research.independent fetch retrieves the pinned test shard and verifies its digest. Keep this cohort separate from training."),
("Additional benchmarks","The "+link("UCI Phishing Websites table","https://archive.ics.uci.edu/dataset/327/phishing+websites")+" contains encoded numeric records. "+link("UCI PhiUSIIL","https://archive.ics.uci.edu/dataset/967/phiusiil+phishing+url+dataset")+" includes URLs and page measurements. Download links, bundled archives and the challenger analysis are in research/."),
("Dated phishing evidence","Use verified entries from "+link("PhishTank","https://phishtank.org/developer_info.php")+" or a dated "+link("OpenPhish feed","https://openphish.com/phishing_feeds.html")+". Save the provider, timestamp, label and collection policy. Restrict access to raw observations."),
("Legitimate examples","Use a versioned "+link("Tranco list","https://tranco-list.eu/")+" to find candidate domains. Review the exact page independently, record reviewer, time and evidence, and import the review. A domain rank alone does not verify every hosted page.")
],[.27,.73])
p("research/README.md provides the input file headers and complete import, export and temporal-test commands. A reviewer’s decision and evidence trail make it possible to correct a label before retraining.")
end("Class mapping matters. LinkSentry uses 1 for phishing. The PhiUSIIL trainer explicitly reverses that source’s legitimate-positive convention.")

start("Model design","Combine page evidence with URL text","The active release adds static HTML measurements and a second estimator that uses short character patterns. Both branches learn from the training partition.")
title("Numeric evidence")
p("The release manifest lists 46 URL features and 61 combined features. The URL features measure length, punctuation, path, suffix and hostname structure. The combined features add page and domain evidence, including hyperlink and media ratios, form behavior, title signals and available domain age. The label and source identifiers stay outside the feature vector.")
title("Character evidence and calibration")
p("The text branch extracts character sequences of length 3, 4 and 5 from the hostname and normalized path. It replaces long token-like path IDs, skips the query and hashes sequences into 65,536 buckets. A sparse linear classifier learns a phishing score. Three regularization settings and five blend weights are compared using grouped out-of-fold training predictions.")
p("The final blend combines the numeric and text scores, then applies a sigmoid calibration map. The validation procedure maximizes balanced accuracy within an 8% false-warning budget. For completed scans the active combined classifier is XGBoost + URL text. Its stored decision threshold is " + f'{m["selected"]["combined"]["threshold"]:.4f}.')
title("What the five model rows mean")
p("Logistic Regression, Decision Tree, Random Forest, XGBoost and the dense neural network each use the numeric combined features and their own calibrated threshold. The runtime displays their actual verdicts alongside the selected ensemble. Disagreements are expected because their fitted functions and thresholds differ.")
end("Inspect ml/feature-schema.json for field definitions, models/enhanced/manifest.json for the serving order, and models/enhanced/metrics.json for candidate configurations and validation scores.")

start("Validation","Compare the five trained classifiers","The table shows accuracy on 2,082 validation addresses. The last column uses the saved combined classifier on 1,592 held-out addresses. The final ensemble appears separately.")
candidates = {(r["algorithm"],r["arm"]):r for r in m["validation_candidates"]}
rows=[]
for family, test in m["test_families"].items():
    u=candidates[family,"url_only"]; v=candidates[family,"combined"]
    rows.append((family,percent(u["validation"]["accuracy"]),percent(v["validation"]["accuracy"]),f'{v["threshold"]:.3f}',percent(test["accuracy"])))
rows.append(("XGBoost + URL text",percent(m["selected"]["url_only"]["validation"]["accuracy"]),percent(m["selected"]["combined"]["validation"]["accuracy"]),f'{m["selected"]["combined"]["threshold"]:.3f}',percent(m["test"]["combined"]["accuracy"])))
table(["Classifier","URL validation","Combined validation","Combined cutoff","Combined test"],rows,[.31,.17,.18,.16,.18])
title("How to interpret the measurements")
p("Accuracy counts all correct classifications. Phishing recall measures the fraction of phishing pages caught. Precision measures the fraction of warnings that were correct. The false-positive rate divides false warnings by the number of legitimate pages. F1 is the harmonic mean of precision and recall. ROC-AUC measures ranking across thresholds.")
p("Very high scores on one curated source can fall sharply on another. Preserve all incorrect labels and abstentions in evaluation records, so changes in coverage or in the class mix remain visible.")
end("The ensemble reached 96.01% on validation. The frozen threshold and independent results on the next pages determine what can be claimed about performance on unseen domains.")

start("Historical evaluation","Measure the held-out error rate","Every one of the 996 test domains is absent from training and validation. This is the original historical test cohort. The earlier release had already been evaluated on it.")
rows=[]
for label,metrics in [("Initial combined",old["test"]["combined"]),("Enhanced URL only",m["test"]["url_only"]),("Enhanced combined",m["test"]["combined"])]:
    a=metrics["counts"]
    rows.append((label,a["tp"],a["tn"],a["fp"],a["fn"],percent(metrics["accuracy"])))
table(["Detector","Phishing caught","Legitimate passed","False warnings","Missed phishing","Accuracy"],rows,[.25,.15,.15,.15,.15,.15])
title("The deployed decision rule")
p("The combined model classified 1,489 of 1,592 addresses correctly. Precision was 95.93%, recall 89.33%, F1 0.925 and ROC-AUC 0.987. It warned on 27 of 880 legitimate addresses (3.07%) and missed 76 of 712 phishing addresses. Accuracy improved by 4.40 percentage points over the initial release.")
p("At this test size the 95% target requires at least 1,513 correct classifications. The deployed model fell short by 24. Changing the threshold after seeing these results would require another untouched cohort to evaluate the changed model.")
title("How to audit a decision")
p("In models/enhanced/heldout_predictions.csv each row contains its record ID, label and both risk scores. Compare a score with the matching threshold in metrics.json. Count a warning with label 1 as a true positive, and a warning with label 0 as a false positive. Join to split_manifest.csv to audit the domain grouping.")
end("Earlier-release results remain in models/initial/. The enhanced release stores per-classifier test results and the SHA-256 fingerprint of the evaluated primary artifact.")

start("External evaluation","Test on a newer website collection","An independently sourced archive contains one reserved page per domain. The observation dates range from September 8 to December 15, 2025. Predictions used the frozen release and cutoffs.")
p("The cohort contained 269 phishing and 269 legitimate domains with no overlap with any evaluated model’s development domains. Of the 538 archived pages, 378 fit the original study’s 256 KiB limit (70.26%). They comprised 231 phishing and 147 legitimate pages. The other 160 produced no verdict.")
rows=[]
for key,label in (("initial","Initial release"),("enhanced","Enhanced release"),("uci967","PhiUSIIL challenger")):
    stats=external["releases"][key]["metrics"]; a=stats["confusion"]
    rows.append((label,percent(stats["accuracy"]["estimate"]),str(a["tp"])+"/231",str(a["fp"])+"/147",f'{stats["roc_auc"]:.3f}'))
table(["Frozen model","Accuracy","Phishing caught","False warnings","ROC-AUC"],rows,[.30,.17,.18,.20,.15])
title("Accuracy, coverage and uncertainty")
p("The enhanced release got 277 of 378 classifications right, for 73.28% accuracy (95% Wilson interval 68.60–77.49%). It missed 71 assessed phishing pages and warned about 30 legitimate pages. Across all 269 reserved phishing domains, 160 received a warning (59.48%).")
p("Compared with the initial release, the enhanced release corrected 31 decisions and introduced 20 errors. The paired gain was 2.91 points (95% interval −0.53 to +6.35). The archive supplied HTML and URLs. Historical DNS, redirects and domain age were unavailable. Live class prevalence and page availability may differ.")
p("A separate XGBoost challenger trained on UCI PhiUSIIL achieved 99.97% on its own 26,178-domain holdout. It flagged every assessed external page. Its frozen artifact stays under research/results/uci967/.")
p("Replaying the current 1 MiB collection rule on these same 538 archived sites produced 503 page-based decisions and 35 address-only decisions. Together they classified 415 of 538 correctly (77.14%), with 33 false warnings and 90 missed phishing sites. This replay uses stored pages and cannot measure live blocking or timeouts. Reproduce it with python -m research.scan_modes.")
end("The newer archive provides no evidence of 95% general accuracy. Complete predictions, paired confidence intervals and the cohort fingerprints are in research/results/independent-comparison.json and independent-predictions.csv.")
