# Detection model release

Release `enhanced` was built on 2026-12-10T11:20:03.781780+00:00. Both clients share the combined-evidence model. The URL-only arm provides the research comparison.

## Data and evaluation

The benchmark file is `dataset_hannousse_mirror.csv`. Its SHA-256 fingerprint is `2297a707f98def73445d4a2882dbadd6f490b9c82743ee284b8d013836fcf22f`. Source and license details accompany the bundled data. Benchmark pages were observed in 2020. These results estimate performance on that collection.

| Split | Addresses | Domains | Phishing | Legitimate |
|---|---:|---:|---:|---:|
| train | 7,739 | 4,643 | 3,693 | 4,046 |
| validation | 2,082 | 995 | 1,293 | 789 |
| test | 1,592 | 996 | 712 | 880 |

The split manifest contains record and registrable-domain fingerprints. The entire domain stays in one split. Within each training fold, the pipeline learns median imputation, missing indicators, correlation filtering, univariate feature selection and scaling. Each algorithm is trained with two settings. A sigmoid calibrator learns on out-of-fold predictions. The calibrated score is the modelâ€™s estimate under the training distribution. Actual browsing populations can differ.

The validation false-warning budget was 8%, a starting operating choice. Thresholds maximize balanced accuracy inside that budget. Final holdout accuracy is compared with the 95% target.

## Validation comparison

| Evidence | Classifier | Threshold | Accuracy | Precision | Recall | F1 | FPR | ROC-AUC |
|---|---|---:|---:|---:|---:|---:|---:|---:|
| url_only | Logistic Regression | 0.838 | 79.30% | 93.62% | 71.54% | 0.811 | 7.98% | 0.940 |
| url_only | Decision Tree | 0.550 | 78.63% | 94.73% | 69.45% | 0.801 | 6.34% | 0.908 |
| url_only | Random Forest | 0.779 | 87.66% | 96.75% | 82.91% | 0.893 | 4.56% | 0.960 |
| url_only | XGBoost | 0.684 | 90.83% | 96.07% | 88.86% | 0.923 | 5.96% | 0.970 |
| url_only | Neural Network | 0.805 | 89.91% | 97.46% | 86.00% | 0.914 | 3.68% | 0.967 |
| combined | Logistic Regression | 0.650 | 92.32% | 95.36% | 92.11% | 0.937 | 7.35% | 0.973 |
| combined | Decision Tree | 0.547 | 87.75% | 95.29% | 84.45% | 0.895 | 6.84% | 0.931 |
| combined | Random Forest | 0.594 | 94.33% | 96.22% | 94.59% | 0.954 | 6.08% | 0.980 |
| combined | XGBoost | 0.715 | 94.72% | 97.82% | 93.58% | 0.957 | 3.42% | 0.985 |
| combined | Neural Network | 0.640 | 91.83% | 95.03% | 91.65% | 0.933 | 7.86% | 0.976 |

## Frozen winners

- **url_only** uses XGBoost + URL text at threshold 0.6478.
- **combined** uses XGBoost + URL text at threshold 0.6073.

The optional text branch learns from hashed character n-grams in the hostname and query-free path. Its regularization and blending weight were selected on out-of-fold training predictions. The ensemble was selected per arm on validation balanced accuracy under the same false-warning budget. Its calibrated score and threshold can differ from all five numeric classifier decisions.

| Evidence | TP | TN | FP | FN | Accuracy | Precision | Recall | F1 | FPR | ROC-AUC |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| url_only | 607 | 837 | 43 | 105 | 90.70% | 93.38% | 85.25% | 0.891 | 4.89% | 0.967 |
| combined | 636 | 853 | 27 | 76 | 93.53% | 95.93% | 89.33% | 0.925 | 3.07% | 0.987 |

The combined model reached 93.53% held-out accuracy. The 95% target was missed. The paired prediction file records both scores for every eligible test record.

## Individual classifiers on the frozen holdout

| Classifier | Accuracy | Precision | Recall | FPR |
|---|---:|---:|---:|---:|
| Logistic Regression | 89.07% | 91.13% | 83.71% | 6.59% |
| Decision Tree | 87.44% | 88.67% | 82.44% | 8.52% |
| Random Forest | 92.15% | 91.28% | 91.15% | 7.05% |
| XGBoost | 92.71% | 96.56% | 86.80% | 2.50% |
| Neural Network | 91.83% | 93.18% | 88.20% | 5.23% |

## Features and operating conditions

URL measurements are derived by the same lexical extractor during training and inference. The combined arm adds archived or observed page-title absence, external favicon, mail form action, registration age in days, external stylesheet count and abnormal form destination. The second schema adds static hyperlink, media, link-tag, anchor, title and copyright features. Constant fields and strongly correlated fields are removed inside training. The active schema and feature order are saved in manifest.json.

Page evidence is collected under a bounded deadline in the service. Missing domain age is supported. An incomplete live page assessment can abstain. The archived benchmark contains precomputed measurements; its accuracy does not quantify live retrieval failures, response latency or current-web prevalence. Check the operational test and newer dated evaluation separately.

The per-candidate fold scores, chosen hyperparameters, Brier scores and validation permutation importance are available in metrics.json. Permutation importance measures the validation AUC change when a feature is shuffled. UI evidence describes observations on the individual page.
