# Acceptance record

The active release is **enhanced**, an XGBoost and URL-character ensemble chosen on validation data. It reached **93.53% held-out accuracy** on 1,592 addresses from 996 unseen domain groups at a threshold of **0.60726**. It correctly warned on 636 phishing pages and passed 853 legitimate pages. It missed 76 phishing pages and warned on 27 legitimate pages. Phishing recall was 89.33% and the false-positive rate was 3.07%. The original release on this cohort reached 89.13% accuracy.

The independent archived-page check produced 277 correct decisions on 378 assessed domains (73.28%). Of 538 reserved domains, 160 exceeded the collection limit. The 95% accuracy requirement remains unmet. [Enhanced model card](../models/enhanced/model-card.md) · [Independent results](../research/results/independent-comparison.json)

| Requirement | Evidence |
|---|---|
| FR-1 Submit public address | Live scan of example.org and automated invalid-scheme, embedded-credential and private-address tests. |
| FR-2 Extract available features | Static form fixture checks external destination, title and iframe. Public retrieval returned HTML indicators and DNS resolution. Domain age can be unavailable. |
| FR-3 Classify pages | A real scan and the API regression used the enhanced release. On a completed scan, Chrome and Edge displayed the primary verdict and five trained classifiers under Compare model predictions. |
| FR-4 Confidence and reasons | Tests exercise page-based results and compare address-only responses against the saved URL-only model score. Release tests cover score-linked explanation behavior. |
| FR-5 Automatic warning | Chrome for Testing and Microsoft Edge ran a controlled browser check covering top-level navigation, phishing warning, return to safety and incomplete outcome. It uses deterministic test responses to trigger the warning. |
| FR-6 Report suspicious sites | API and rendered web form created receipts and admin queue entries. |
| FR-7 Private history | Two-account test verified ownership and logout invalidation. A synthetic query value was absent from saved history. |
| FR-8 Review and release | Reviewed a submitted fixture, trained a real candidate in an isolated store, activated it, checked the serving version and rolled back. Candidate evaluation keeps final test data closed. |
| FR-9 Accounts | Verified registration, incorrect-password rejection, sign-in and sign-out. |
| NFR-1 and NFR-5 Timing and concurrency | On two public example sites after training, 12/12 sequential and 12/12 four-at-a-time HTTP attempts returned complete verdicts within three seconds. Sequential median 1,143 ms, p95 1,631 ms. Four-at-a-time median 1,864 ms, p95 2,237 ms. In a separate run overlapping training and other checks, 11/12 sequential and 4/12 concurrent attempts returned complete verdicts within the target. The other attempts abstained. Both runs are saved in research/results/timing*.json. |
| NFR-2 Accuracy | See the held-out results above and the calibrated operating threshold in the release manifest/model card. |
| NFR-3 Usability | Automated desktop and 390-pixel mobile-width UI walkthrough passed. A study with representative people remains open. Ask participants to scan a controlled address, explain the warning, and return to safety. Record task completion, assistance and confusion individually. |
| NFR-4 Privacy and security | Tested session expiration on logout, role enforcement, cross-origin rejection and history redaction. Passwords use salted scrypt; session tokens are stored as digests. HTTPS deployment configuration is supplied. Local browser checks ran on loopback. |
| NFR-6 Reliability | Invalid inputs receive clear errors. If a valid address supplies insufficient HTML, its URL-only classifier returns a scoped verdict and a collection note. The collector enforces content, redirect, concurrency and time limits; a timed-out worker is replaced. |
| NFR-7 Portability | Chrome-family and Edge verification was performed on Windows. Other desktop operating systems still require field verification. |
| NFR-8 Maintainability | Extractor, training, serving and browser clients are separate. Validated schema, model checksums, versioned directories and activation records support replacement and rollback. |

Browser measurements from form submission to visible result finished within three seconds on all six attempts per browser. Chrome recorded a 1,101.5 ms median and 1,297 ms p95. Edge recorded a 1,089.5 ms median and 1,330 ms p95. Each completed result exposed five distinct classifier rows. The samples and browser versions are in research/results/browser-timing.json.

The full Python regression suite passed 16 tests with real administrator retraining enabled. The controlled Chrome for Testing and Edge extension checks also passed. The verified deployment listens on this Windows computer at http://127.0.0.1:8765/. Public DNS, hosting and TLS have not been provisioned.

## Live collection update

The updated scanner returned an address-only assessment for Namecheap when the site returned HTTP 403. Gemini, Wikipedia, Python.org and example.org supplied usable HTML in the live check. Chrome also opened a historical entry on a mobile-width screen and ran a fresh homepage scan. The 17-test regression suite and the Chrome for Testing and Edge extension checks passed.

An offline replay of the same 538 reserved external domains yielded 503 combined decisions and 35 URL-only decisions under the new 1 MiB cap. It recorded 415 correct predictions, 33 false warnings and 90 misses. Network availability and live fetch time are outside the replay. [Measured results](../research/results/scan-modes.json)

## Participant tasks

Use one row per actual participant and task. Use anonymous IDs. Ask each person to (1) scan a known public example page, (2) explain a controlled phishing warning and (3) return to safety. Use the controlled browser fixture for the warning. Record what the person did before offering help.

| Participant ID | Task | Completed unaided / with help / incomplete | Time | Point of confusion |
|---|---|---|---|---|
| | | | | |
