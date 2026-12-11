# Detection model release

Release `initial` was built on 2026-12-09T17:39:20.047820+00:00. Both clients share the combined-evidence model. The URL-only arm provides the research comparison.

## Data and evaluation

The benchmark file is `dataset_hannousse_mirror.csv`. Its SHA-256 fingerprint is `2297a707f98def73445d4a2882dbadd6f490b9c82743ee284b8d013836fcf22f`. Source and license details accompany the bundled data. Benchmark pages were observed in 2020. These results estimate performance on that collection.

| Split | Addresses | Domains | Phishing | Legitimate |
|---|---:|---:|---:|---:|
| train | 7,739 | 4,643 | 3,693 | 4,046 |
| validation | 2,082 | 995 | 1,293 | 789 |
| test | 1,592 | 996 | 712 | 880 |

The split manifest contains record and registrable-domain fingerprints. The entire domain stays in one split. Within each training fold, the pipeline learns median imputation, missing indicators, correlation filtering, univariate feature selection and scaling. Each algorithm is trained with two settings. A sigmoid calibrator learns on out-of-fold predictions. The calibrated score is the modelâ€™s estimate under the training distribution. Actual browsing populations can differ.

The validation false-warning budget was 10%, a starting operating choice. Thresholds maximize phishing recall inside that budget. Final holdout accuracy is compared with the 95% target.

## Validation comparison

| Evidence | Classifier | Threshold | Accuracy | Precision | Recall | F1 | FPR | ROC-AUC |
|---|---|---:|---:|---:|---:|---:|---:|---:|
| url_only | Logistic Regression | 0.676 | 81.65% | 92.69% | 76.49% | 0.838 | 9.89% | 0.927 |
| url_only | Decision Tree | 0.445 | 86.46% | 93.32% | 84.22% | 0.885 | 9.89% | 0.928 |
| url_only | Random Forest | 0.540 | 90.30% | 93.74% | 90.41% | 0.920 | 9.89% | 0.964 |
| url_only | XGBoost | 0.540 | 90.59% | 94.06% | 90.56% | 0.923 | 9.38% | 0.966 |
| url_only | Neural Network | 0.513 | 91.02% | 93.82% | 91.57% | 0.927 | 9.89% | 0.970 |
| combined | Logistic Regression | 0.726 | 87.99% | 94.69% | 85.46% | 0.898 | 7.86% | 0.957 |
| combined | Decision Tree | 0.442 | 87.42% | 93.50% | 85.69% | 0.894 | 9.76% | 0.941 |
| combined | Random Forest | 0.532 | 92.41% | 93.96% | 93.81% | 0.939 | 9.89% | 0.974 |
| combined | XGBoost | 0.446 | 93.13% | 94.03% | 94.97% | 0.945 | 9.89% | 0.979 |
| combined | Neural Network | 0.563 | 92.89% | 95.04% | 93.43% | 0.942 | 7.98% | 0.977 |

## Frozen winners

- **url_only** uses Neural Network at threshold 0.5133.
- **combined** uses XGBoost at threshold 0.4455.

| Evidence | TP | TN | FP | FN | Accuracy | Precision | Recall | F1 | FPR | ROC-AUC |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| url_only | 589 | 740 | 140 | 123 | 83.48% | 80.80% | 82.72% | 0.817 | 15.91% | 0.925 |
| combined | 637 | 782 | 98 | 75 | 89.13% | 86.67% | 89.47% | 0.880 | 11.14% | 0.965 |

The combined model reached 89.13% held-out accuracy. The 95% target was missed. The paired prediction file records both scores for every eligible test record.

## Features and operating conditions

URL measurements are derived by the same lexical extractor during training and inference. The combined arm adds archived or observed page-title absence, external favicon, mail form action, registration age in days, external stylesheet count and abnormal form destination. Constant fields and strongly correlated fields are removed inside training. The active schema and feature order are saved in manifest.json.

Page evidence is collected under a bounded deadline in the service. Missing domain age is supported. An incomplete live page assessment can abstain. The archived benchmark contains precomputed measurements; its accuracy does not quantify live retrieval failures, response latency or current-web prevalence. Check the operational test and newer dated evaluation separately.

The per-candidate fold scores, chosen hyperparameters, Brier scores and validation permutation importance are available in metrics.json. Permutation importance measures the validation AUC change when a feature is shuffled. UI evidence describes observations on the individual page.
