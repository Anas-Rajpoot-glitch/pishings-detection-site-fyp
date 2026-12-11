from pathlib import Path
base=Path(__file__).resolve().parent
exec(compile((base/'framework.py').read_text(encoding='utf-8'),'framework.py','exec'))
cover()
start("Getting started","Run the checker on your computer","The source folder includes a trained model, inference service, web interface and unpacked extension. Page inspection needs internet access. Training can run on the bundled historical CSV.")
table(["Task","How to do it"],[
("Prepare Windows","Use 64-bit Python 3.14. From the source folder, run <b>Setup.cmd</b> to create .venv and install requirements.txt. On the prepared machine the environment already exists."),
("Start the app","Run <b>Start.cmd</b>. Open http://127.0.0.1:8765/ and leave the process running while using the checker or extension."),
("Check the service","Open /api/status. A ready response includes the active model version. Submit https://example.org/ to exercise collection, model scoring and display."),
("Create an administrator","Run <b>Create admin.cmd</b> locally. Provide an email, display name and password at the prompts. Sign in and open Administration. Public registration creates ordinary user accounts."),
("Install the extension","Download the ZIP from the browser extension page. Extract it, enable Developer mode on the browser’s extensions page and choose Load unpacked. Select the folder that contains manifest.json."),
],[.28,.72])
title("Run from PowerShell")
code(r'''$py = ".\.venv\Scripts\python.exe"
& $py -m uvicorn app.main:app --host 127.0.0.1 --port 8765''')
p("Use the PDF bookmarks to jump between collection, dataset preparation, model selection, evaluation and deployment. Commands throughout assume the current directory contains manage.py.")
end("A completed scan shows a hostname, assessment scope, verdict and model confidence. An address-only result includes the reason page inspection was unavailable.")

start("Implementation","Trace one website scan","The web checker and browser extension use one scoring endpoint. The model is trained ahead of time; it does not learn from an incoming scan.")
table(["Stage","What the implementation does"],[
("1. Accept","The client submits a public HTTP(S) address to POST /api/scans. FastAPI checks format and rate limits. The server derives the user identity from its session cookie, when supplied."),
("2. Collect","A bounded pool of four child processes collects static HTML. Each worker resolves and validates the destination before connecting. An optional registration lookup runs alongside page retrieval."),
("3. Transform","The extractor builds named numeric features. The inference wrapper arranges them in release order, then applies the saved preprocessing. It distinguishes missing evidence from a measured zero."),
("4. Decide","The approved classifier produces a score. The stored calibration and threshold turn the score into a verdict. The service returns evidence and can give a directionally relevant model explanation."),
("5. Display","The UI shows the result and guidance. A phishing result can redirect an opted-in browser tab to an extension-owned warning. The server saves a minimal result for a signed-in web user."),
],[.23,.77])
title("The persistence boundary")
p("SQLite stores accounts, hashed session tokens, private scan history, reports, training jobs, releases and activation events. Model artifacts live outside the static web directory. The administrator can change the active release without editing the client code.")
end("Code map: app/main.py defines routes and permissions. app/service.py coordinates scans. app/workers.py controls workers. ml/engine.py loads and scores supported releases.")

start("Implementation","Collect evidence under a deadline","A URL alone can hide a risky form, and a web page can take too long to respond. The collector measures both the information it obtained and whether the scan can finish reliably.")
title("Address and domain")
p("The service accepts standard HTTP and HTTPS ports and rejects embedded credentials, private destinations and malformed addresses. It strips fragments. The collector checks every resolved address, pins the connection to an approved public IP, and verifies the certificate for the original TLS hostname. Redirects receive the same public-destination checks.")
title("Page structure")
p("Beautiful Soup parses the retrieved HTML. The collector measures selected observable properties, including form actions, third-party destinations, hyperlinks, title presence, site icon location, stylesheets and frames. It resolves relative references against the document base. A third-party sign-in form is an observation that a model can weigh alongside other evidence.")
title("Resource and privacy controls")
p("The collector accepts plain and gzip-compressed HTML with a 1 MiB cap on both transferred and expanded data. The worker never executes scripts or submits forms. A worker exceeding its deadline is killed and replaced. A worker can return without domain age when the registration service is unavailable. If the page is unavailable, the separately trained address model scores the hostname and URL structure. Its result identifies the missing page evidence.")
code('''Illustrative response states
combined   address + page model, verdict and confidence
url_only   address model, verdict, confidence and page_note
HTTP 422          the submitted address is invalid''')
end("Changing a feature definition also changes the meaning of the trained weights. Version the definition, update fixtures, retrain and evaluate the release before switching the serving pointer.")

start("Data preparation","Build the learning table","Each record describes an observed address and a verified or source-provided label. The phishing class is 1 and the legitimate class is 0. Preserve the observation date and source alongside the label.")
table(["Collection","Role in the system"],[
("Historical development set","The bundled Hannousse–Yahiouche teaching mirror has 11,430 records with balanced original classes. It contains address strings and archived numeric features. The distribution fingerprint and source citation are in data/benchmark/DATA-SOURCE.txt."),
("Cleaning","Remove invalid addresses, deduplicate canonical addresses and quarantine inconsistent labels. For this benchmark 11,413 usable addresses remain. Metadata and labels stay outside the feature matrix."),
("Domain groups","Derive the registrable domain using a fixed local suffix list. Keep every domain in one split. For the original comparison the split has 7,739 training, 2,082 validation and 1,592 test addresses."),
("New observations","research/intake.py imports provider snapshots and records collection time and provenance. Ranked domains are candidates for legitimate labels; exact pages need independent dated evidence."),
("Separate checks","The UCI dataset supplies a standalone feature-table benchmark. A newer, 80-domain pilot supplies a dated URL-only check. Their input definitions and populations differ from the main detector’s evaluation."),
],[.30,.70])
p("For new data, keep source files, their checksums, the label mapping and a split manifest. Check exact duplicates and group overlap before fitting. Keep training and evaluation snapshots separate. "+link("Original benchmark and data dictionary","https://data.mendeley.com/datasets/c2gw7fy2j4/3"))
end("The distributed CSV is a mirror. Its byte fingerprint differs from the publisher’s file. Identify the exact input hash whenever you reproduce or publish a number.")

start("Model construction","Fit, calibrate and select a release","A training run must save what the production API needs to reproduce its scores. The release includes more than a classifier: column order, preprocessing, calibration, decision threshold and integrity metadata are all part of the result.")
title("Why compare two feature sets?")
p("The URL-only arm uses measurements available before fetching HTML. The combined arm adds page and available domain evidence. Use the same record IDs, labels and domain partitions for both arms. In live mode a failed page collection selects the URL-only model. Report the share of scans using each model alongside accuracy.")
title("How the original pipeline learns")
p("The original comparison fits Logistic Regression, Decision Tree, Random Forest, XGBoost and a small dense Keras neural network for each arm. Within each training fold it fits imputation, missing indicators, correlation filtering, feature selection and scaling. Three domain-grouped folds compare two parameter settings per family.")
p("It fits a sigmoid calibration map to out-of-fold training scores, refits the classifier on training rows, then chooses its decision threshold on validation. Validation controls the false-warning trade-off. The release carries the calibrator and fixed threshold into inference. The revised training procedure and its results are recorded on the following pages.")
title("Read one score correctly")
p("For a threshold of 0.60 and a calibrated phishing score of 0.83, the output is Phishing with 83% model confidence. With a score of 0.18, the output is Legitimate with 82% model confidence. These numbers are examples. Confidence describes the model on its evidence and calibration population; it does not verify a website’s identity.")
end("Prevent leakage: fit every learned transform on training rows. Select features, hyperparameters and cutoffs before evaluating the final candidate on independent data.")

exec(compile((base/'experiment.py').read_text(encoding='utf-8'),'experiment.py','exec'))

start("Training operations","Reproduce training on your machine","Use a fresh release directory for each attempt. The script can run while the current approved model continues serving. Keep the original release and score files for comparison.")
title("1. Check the environment and dataset")
code(r'''$py = ".\.venv\Scripts\python.exe"
& $py --version
Get-FileHash .\data\benchmark\dataset_hannousse_mirror.csv
& $py -m ml.train --help''')
p("Use requirements.txt and the Python version prepared by Setup.cmd. Compare the data fingerprint with the stored metrics. Use the same source, group policy, label encoding and feature version when reproducing a past experiment.")
title("2. Train and inspect a candidate")
exec(compile((base/'commands.py').read_text(encoding='utf-8'),'commands.py','exec'))
title("3. Retrain from reviewed cases")
p("In Administration, verify each report against independent evidence and record a review note. Start training once. The job snapshots approved labels, protects reserved domains, fits candidates outside the scan process and records validation results. An administrator inspects the metrics before activating a candidate. Each new scan records the active version.")
end("If training fails, inspect the job detail and fix its input or dependency. Keep the current release in service. Use a fresh directory on retry so the previous artifacts stay reproducible.")

start("Interface and clients","Use the checker and browser warning","The dark interface brings the scan form and decision into one workspace. The client displays real service and account state. Its responsive layouts support narrower screens and keyboard navigation.")
table(["View","Workflow and behavior"],[
("Scanner","Enter a public address, submit it and wait for the result. Inspect the verdict and observed signals. For an address-only assessment, read the page-access note. A saved history entry lets you scan the domain homepage again. Report a website separately if its content warrants human review."),
("History","Sign in to view your previous checks. The application scopes the database query to the session owner. The history row stores a hostname and result, excluding the submitted query values."),
("Reports","Submit an address and a brief reason. Keep personal information out of the note. A report gets a receipt. Reviewers record a decision and its supporting evidence before any record becomes training data."),
("Browser warning","The Manifest V3 service worker watches eligible top-level navigations after opt-in. It posts anonymously. A per-tab generation and document check discards stale replies when a user navigates away."),
("Return to safety","A phishing result opens the extension’s local warning page. Return to safety opens the configured checker. The extension responds after navigation begins; warning latency matters."),
],[.28,.72])
p("Install the extension in Chrome or Edge using Load unpacked. In Settings, select the local checker or your own HTTPS origin. In the popup, enable automatic checks. Disable the setting to stop automatic submission. The extension skips addresses containing common sensitive query parameters.")
end("Web sources are under web/. Extension permissions, service-worker logic, popup, warning and settings are under extension/. Repackage the ZIP through /extension.zip after editing the extension.")

start("Research reproduction","Repeat the independent test","Use the same saved model, threshold, domain list and archived pages. These commands use the distributed source tree. The archive reader is an optional research dependency.")
code(r'''$py = ".\.venv\Scripts\python.exe"
& $py -m pip install pyarrow==26.0.1
& $py -m research.independent fetch
& $py -m research.independent freeze
& $py -m research.independent prepare
$arms = @("models/initial","models/enhanced","research/results/uci967")
& $py -m research.independent evaluate --releases @arms''')
title("What each command produces")
p("Fetch downloads or verifies the pinned Parquet shard. Freeze excludes historical domains and saves immutable record and domain fingerprints. Prepare parses the stored HTML and applies the original experiment’s 256 KiB cap. Evaluate checks every model’s domain membership, scores eligible rows and writes independent-comparison.json and independent-predictions.csv. It never needs to visit the listed websites.")
title("Rebuild the separate UCI challenger")
code(r'''& $py -m research.uci967_challenger --out research/results/uci-rebuild''')
p("The input archive is research/data/uci-967.zip. The script drops protected domains, takes one canonical record per domain, trains two tree models, chooses the threshold on validation, and evaluates its held-out groups. Its model is a research comparison. The active website uses the enhanced application release.")
end("Use research/README.md to repeat the original UCI 327 comparison and the dated URL-only pilot. They use different inputs and address different evaluation questions.")

start("Service reference","Connect clients and protect accounts","The frontend is served from the same origin as the API. Use JSON bodies and the X-Requested-With: LinkSentry header for mutations. A browser session cookie is used for private actions.")
table(["Route","Purpose"],[
("GET /api/status, /api/session","Read model readiness and the current user. A guest session returns user=null."),
("POST /api/scans","Submit a URL. A complete response includes host, model version, elapsed time, verdict, confidence and reasons. analysis_mode identifies the evidence used, and page_note explains an address-only result."),
("POST /api/auth/register, /login, /logout","Use the full /api/auth/ prefix for each route. Create an account, rotate the authenticated session, or revoke the token and clear the cookie."),
("GET /api/history","Return private rows for the signed-in user. Use offset for older pages. The server selects the owner from the verified session."),
("POST /api/reports","Send the URL and a reason. The review display excludes the query and fragment. Free-text notes are visible to the administrator."),
("GET /api/admin/overview; PATCH /api/admin/reports/{id}","Inspect reports, training jobs and model releases. Submit a review decision and supporting note on a pending report."),
("POST /api/admin/training; POST /api/admin/releases/{id}/activate","Start an evaluated candidate or explicitly switch the active release. Both require an administrator session."),
],[.46,.54])
p("Passwords use salted scrypt. SQLite stores digests of random session tokens and checks expiry. Secure cookies apply over HTTPS. Browser-origin checks and a custom header protect state changes. Rate limits and the bounded worker pool limit pressure on the service.")
end("Ordinary signup cannot assign the administrator role. Provision it locally. The browser extension does not need administrator credentials to request a scan.")

start("Operations","Test, deploy and recover","A green regression suite is one part of acceptance. Also exercise a real public scan, incomplete evidence, browser warning, private history, administrator approval and rollback on the machine where you will run the service.")
code(r'''$py = ".\.venv\Scripts\python.exe"
& $py -m pytest -q tests ml research
$env:LINKSENTRY_TEST_TRAIN = "1"
& $py -m pytest -q tests/test_workflows.py
Remove-Item Env:\LINKSENTRY_TEST_TRAIN''')
title("Public deployment")
p("Serve the UI and API over HTTPS behind the supplied Caddy reverse proxy. Set LINKSENTRY_DOMAIN for the proxy, LINKSENTRY_HOSTS for valid app hostnames and LINKSENTRY_SECURE_COOKIES=1. Bind the backend to loopback. Restrict worker egress at the network boundary and enable access only to the public destinations the installation requires.")
title("Measure actual response time")
p("With the service running, execute research/time_scans.py for HTTP latency and research/browser_timing.cjs for submit-to-visible-result measurements. The browser script needs Node.js, Playwright and the named browsers. Record cache conditions, machine, concurrency, completed verdicts, median, p95 and the share within three seconds.")
title("Back up and roll back")
p("Stop the service for a consistent filesystem backup. Copy the entire private state directory and the packaged model directories together. Restore them together, start the API, inspect /api/status and scan a controlled page. To revert a model update, activate the previous release and verify the next scan’s model version.")
end("Keep release files and backups writable only by authorized operators. Loading a serialized classifier requires trusting its source. A checksum detects an unexpected change; it does not establish provenance.")

start("Troubleshooting","Diagnose an unexpected result","Save the model version, error category and non-sensitive evidence needed to reproduce the issue. Check the first boundary where observed behavior diverges from expected behavior.")
table(["Symptom","Check and remedy"],[
("Site will not open","Confirm the service terminal is running and port 8765 is free. Run /api/status. If dependencies are missing, use Setup.cmd from the project folder."),
("Address only","Read the page note. A website can restrict automated access. Check the worker queue, DNS, TLS, redirect count, response type and collection deadline. Domain registration failure alone can be represented as missing data."),
("Training fails","Check the virtual environment, CSV columns, label mapping, reviewed JSON, destination directory and available disk space. Existing populated release directories are protected from overwrite."),
("Web and offline scores differ","Compare the release ID, feature order, missing features, source observation date, extraction definitions, calibration and operating threshold. Re-run with identical stored evidence."),
("Extension silent","Confirm automatic checks are enabled, the service URL is correct, the page is eligible and the API responds. Try Check this tab and inspect the popup for an incomplete status."),
("Many false warnings or misses","Measure errors separately by class, source, domain family and date. Examine disagreement cases on development data. Reserve a new untouched evaluation set for the next model decision."),
],[.32,.68])
p("Further reading: "+link("Dataset record","https://data.mendeley.com/datasets/c2gw7fy2j4/3")+"  /  "+link("PhreshPhish archive","https://huggingface.co/datasets/phreshphish/phreshphish")+"  /  "+link("Grouped cross-validation","https://scikit-learn.org/stable/modules/cross_validation.html")+"  /  "+link("Probability calibration","https://scikit-learn.org/stable/modules/calibration.html")+"  /  "+link("Browser navigation API","https://developer.chrome.com/docs/extensions/reference/api/webNavigation")+".")
end("Artifacts for audit: model manifest, source fingerprint, split manifest, selected threshold, held-out predictions, paired evaluation and independent-cohort results.")
start("Acceptance","What has been verified","The active Windows service produced a live verdict, reasons, confidence and five model outputs for a public example page. The results below separate functional checks from field measurements.")
table(["Check","Observed result"],[
("Application workflows","The original 16-test suite passed with retraining enabled. The 17-test scan-mode regression suite also passed. It exercised accounts, private history, review, actual training, activation and rollback in isolated state."),
("Browser extension","Automatic scan, controlled warning, return to safety and incomplete outcomes passed in Chrome for Testing and Microsoft Edge. The warning test used a deterministic local fixture."),
("Browser response time","All six visible scans in each browser completed within three seconds on the two example sites. Chrome median 1,102 ms and p95 1,297 ms. Edge median 1,090 ms and p95 1,330 ms. Each complete result displayed the five model rows."),
("HTTP response time","After training, all 12 sequential and all 12 four-at-a-time scans returned verdicts within three seconds. Sequential median/p95 were 1,143/1,631 ms. Concurrent median/p95 were 1,864/2,237 ms."),
("Under other workload","A separate run overlapping training and other checks returned 11/12 sequential verdicts and 4/12 concurrent verdicts within three seconds. The other attempts used the earlier release’s incomplete-check path. Both timing files are retained."),
("Field acceptance","The 95% held-out accuracy goal remains unmet. Public HTTPS deployment, other desktop operating systems and a study with representative users require field verification.")
],[.28,.72])
p("For the participant study, record an anonymous ID, device, task, completion time, assistance and points of confusion. Ask each person to scan a public example page, interpret a controlled warning and return to safety. A recording table is in docs/acceptance.md.")
end("Launch on this computer at http://127.0.0.1:8765/. To use a public service origin, configure and verify your own domain, hosting and TLS as described in Operations.")
c.save()
print(number,OUT)
