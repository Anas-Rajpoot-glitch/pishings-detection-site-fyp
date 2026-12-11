# LinkSentry

LinkSentry checks a public website for signs of phishing. Its web checker and Chrome/Edge extension call the same FastAPI service and approved model. The repository includes a trained release. You can run a scan immediately without first downloading data or retraining.

## Deploying with Vercel

Vercel serves the interface and the FastAPI backend together from the repository root. Choose the FastAPI framework and leave install, build and output overrides empty. The Python 3.13 runtime installs the inference dependencies in `requirements.txt` and loads the versioned models in `models/`. Live page checks use bounded work inside the function. The desktop service keeps its local SQLite database and subprocess pool.

1. Import the GitHub repository into Vercel. Connect a **Supabase** Postgres project to the **Production** environment from Vercel Marketplace. Its server-only `POSTGRES_URL` is detected automatically. For an existing Supabase project, use its transaction-pooler URL as `LINKSENTRY_DATABASE_URL`. Keep preview environments isolated from production data.
2. Deploy or redeploy after connecting the database. The first API request initializes the private `linksentry` schema and registers the packaged releases. Visit `/api/status` and check both `ready` and `storage_ready`, then sign in, scan a link and reopen history. With no database configured, anonymous scans still work and status reports `storage_ready: false`. Durable operations require the database.
3. Admin retraining uses Vercel Sandbox in the same project. Deploy from the connected production Git branch so the worker can clone the exact deployed commit. The administrator's request starts one isolated training job with a 40-minute execution limit. The API passes reviewed features and domain fingerprints to the sandbox, which has no database login. When the job finishes, it returns a receipt for that job. The API reads the model files from its own sandbox, verifies the model manifest, and saves the candidate and its weights in one transaction. An admin activates it from the site. Sandbox compute counts toward the Vercel account's usage limits.
4. To provision the first administrator, use `python manage.py admin` in the project environment with that production database variable set. Use the interactive password prompt. For a custom domain, add the exact hostname to `LINKSENTRY_HOSTS` on Vercel and redeploy. Vercel's own deployment and production hostnames are picked up automatically.

Release models, training data and evaluation results are included. To reproduce the independent archived-page study, run `python -m research.independent fetch` from the project environment to restore its pinned PhreshPhish test shard. See the [research instructions](research/README.md) for the optional evaluation dependency and replay commands.

## Start on Windows

The [System and Model Handbook](docs/LinkSentry%20-%20System%20and%20Model%20Handbook.pdf) covers installation, source data, feature extraction, training, independent evaluation and operation. The acceptance record links implementation requirements to observed results.

1. On the prepared machine, double-click **Start.cmd** if the service is stopped. On a fresh machine, install 64-bit Python 3.14 and run **Setup.cmd** first. Recreate the virtual environment when moving between machines.
2. Open **http://127.0.0.1:8765/**. Paste a complete public HTTP or HTTPS URL and choose **Scan website**. Public scans require internet access.
3. **Create an account** to retain a private scan history. Results identify the evidence behind a warning, a low-risk decision or an inconclusive assessment. An exact historical match shows its source. Saved entries offer a fresh scan of the domain homepage.
4. To administer the service, double-click **Create admin.cmd**. Enter the administrator email, display name and password at the local prompts. Sign in with that account and open **Administration**. Public signup creates an ordinary user.
5. Under **Browser extension**, download the ZIP and extract it. Enable Developer mode at chrome://extensions or edge://extensions and choose **Load unpacked**. Select the folder containing manifest.json. Open LinkSentry’s popup and enable automatic checks. The source directory extension/ can also be loaded directly.

Use Ctrl+C in the launcher terminal to stop a foreground server. On another desktop OS, install the pinned requirements in a fresh Python 3.14 environment and run python -m uvicorn app.main:app --host 127.0.0.1 --port 8765 --no-access-log. Windows is the verified platform.

## One scan through the system

The service first checks a local index of 106,864 distinct URLs labeled bad in the Kaggle source. A match returns **Reported phishing** before contacting the site. Matching preserves the host, path and query. A dataset entry without a scheme can match HTTP or HTTPS. Historical labels describe specific addresses and can become stale. A good dataset label never grants a pass.

For unmatched addresses, the existing classifier and a second URL-text classifier trained on Kaggle supply the decision. The service warns if the original classifier warns or the Kaggle classifier scores at least 0.90. **Likely legitimate** requires usable page evidence and both risk scores at or below 0.20. All remaining cases are **Inconclusive**, including an unreachable page that produces no strong warning. These cutoffs are operating choices. An affirmative pass can still be wrong.

### Kaggle data and training

The original archive is in `data/kaggle-phishing-site-urls.zip`. Of 549,346 rows, the importer excluded 11,422 unsupported addresses, combined 38,793 repeated keys and excluded one conflicting key. The deployed linear classifier fitted all 499,130 retained address records using hashed character n-grams in the hostname and path. The data contains URL labels only. The established page classifier continues to use its original HTML training data. [Kaggle dataset by Tarun Tiwari](https://www.kaggle.com/datasets/taruntiwarihp/phishing-site-urls)

Run `python -m ml.train_kaggle` from the project environment to rebuild the versioned URL classifier and exact-match index. Restart the service to load the rebuilt artifact. This dataset layer applies across primary model releases. The separate evaluation fit held out 29,805 entire domains and achieved 92.47% model-only accuracy on 100,246 URLs at a 0.50 cutoff. Exact matching was disabled for that measurement. [Training record](models/url-intelligence/training.json)

For a replay of the stricter end-to-end model decision on newer archived pages, run `python -m research.scan_modes --strict`. It excluded 64 overlapping domains. Of 474 remaining sites, 175 phishing sites were warned about, 22 passed, and 56 were inconclusive. Of the legitimate sites, 121 passed, 34 were flagged, and 66 were inconclusive. [External replay results](research/results/strict-scan-modes.json)

The client posts an address to /api/scans. The service validates the URL, extracts address features and sends it to a warmed, bounded subprocess pool. The collector validates all DNS answers, connects to a vetted public IP and verifies the TLS hostname. Each redirect receives the same checks. It retrieves a bounded HTML response, parses static structure and attempts a bounded registration lookup. Page scripts, forms and linked resources are never executed. Unavailable domain age is missing data. The collector supports plain and gzip-compressed pages up to 1 MiB. If the site blocks the request, exceeds the limit or times out, the trained URL-only model returns a separate address-risk assessment and the reason page content was unavailable.

The selected combined model scores the feature row using its saved preprocessing, calibration and threshold. Where available, one score-linked explanation accompanies the observed page signals. A signed-in user's history retains the hostname and result. The extension scans anonymously and can warn after a public navigation has started. An address-only result assesses URL patterns. It cannot verify the page, its forms or its operator.

## Report review and model updates

Submit a suspicious address through **Report a link**. An administrator opens the report, investigates the evidence and records a decision with a note. A user submission alone does not label the training set. Report records store a review address with its query and fragment removed. Keep sensitive information out of free-text notes.

**Start training** snapshots the reviewed labels and runs model comparison in a background process. Only one training job is active at a time. The previously approved model continues serving. Check the job status, inspect candidate metrics under **Model releases**, then activate the desired release. Activating an earlier release rolls back. Each scan records its model version.

## Source and evidence

| Location | Contents |
|---|---|
| app/ | API, accounts, SQLite, public-page retrieval workers and release management |
| web/ and extension/ | Web interface and unpacked Manifest V3 extension |
| ml/ and models/initial/ | Feature definitions, training, learned parameters, measured results, split manifest and model card |
| data/benchmark/ | Historical labeled training CSV and its provenance |
| research/ | Feed intake, independent UCI benchmark, newer-domain pilot, timing checks and editable 30-week work plan |
| tests/ | API/account/privacy/release workflows and controlled browser-extension checks |
| docs/acceptance.md | Requirement-by-requirement verification, targets and remaining field validation |
| docs/architecture.drawio | Editable system and release-flow diagram |
| state/ | Private runtime database, sessions, reviews, candidate models and service logs |

The default [enhanced model](models/enhanced/model-card.md) combines XGBoost with a URL character classifier. Expand **Compare model predictions** on a completed scan to see the five numeric classifiers' own verdicts and confidence scores. The original model is available for rollback.

Before adding the Kaggle URL model and stricter policy, the enhanced classifier achieved **93.53% accuracy** on 1,592 historical held-out addresses across 996 unseen domains, up from 89.13%. It gave 27 false warnings and missed 76 phishing pages. On a later independent collection it achieved **73.28%** on 378 assessed sites. An additional 160 of the 538 reserved sites exceeded that historical evaluation’s 256 KiB limit. See the [external comparison](research/README.md) and [acceptance record](docs/acceptance.md).

## Reproduce training and tests

Run these commands in this directory using PowerShell. Choose a fresh output directory for each training run.

~~~powershell
$py = ".\.venv\Scripts\python.exe"
& $py -m pytest -q tests ml research
& $py -m ml.train --output models/experiment-01 --validation-only
& $py -m ml.heldout --release models/experiment-01
~~~

For the longer approval-and-rollback integration check, set $env:LINKSENTRY_TEST_TRAIN="1" before running pytest tests/test_workflows.py. The test uses a temporary database, real candidate training and isolated test credentials. To rerun public HTTP timings against a running service use python research/time_scans.py. Browser test scripts require Node.js and Playwright. The extension test uses Chrome for Testing and installed Microsoft Edge. Set CHROME_TEST_BINARY to select Chrome for Testing.

## HTTPS deployment and recovery

Run Uvicorn on loopback behind the supplied Caddyfile. Set LINKSENTRY_DOMAIN for Caddy to a DNS name you control, set LINKSENTRY_HOSTS to that hostname plus localhost and 127.0.0.1, and set LINKSENTRY_SECURE_COOKIES=1. Allow inbound HTTPS to Caddy and permit its certificate issuance. Keep the backend port private and trust forwarding headers only from the local proxy. Set the extension’s **Settings → Detection service** to the exact HTTPS origin and approve its host permission.

Use a low-privilege service account and restrict network egress to public destinations. The collector uses bounded child processes and address validation; operating-system or container egress controls provide the deployment network boundary. Only administrators should be able to write model files. Keep the database, snapshots and logs outside the static web root. Set LINKSENTRY_STATE for an alternate private storage location.

For a consistent backup, stop the service and copy the complete state directory plus the referenced model directories. Restore them together and restart. Confirm /api/status returns ready and verify a known benign page. The local run records no remote deployment or public certificate.
