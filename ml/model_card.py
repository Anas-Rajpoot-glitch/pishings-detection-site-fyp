"""Render a human-readable report from one completed model release."""
import argparse
import json
from pathlib import Path


def render(folder):
    report = json.loads((folder / "metrics.json").read_text(encoding="utf-8"))
    manifest = json.loads((folder / "manifest.json").read_text(encoding="utf-8"))
    lines = [
        "# Detection model release", "",
        f"Release `{manifest['version']}` was built on {report['created_at']}. "
        "Both clients share the combined-evidence model. The URL-only arm provides the research comparison.", "",
        "## Data and evaluation", "",
        f"The benchmark file is `{report['dataset_file']}`. Its SHA-256 fingerprint is "
        f"`{report['dataset_sha256']}`. Source and license details accompany the bundled data. "
        "Benchmark pages were observed in 2020. These results estimate performance on that collection.", "",
        "| Split | Addresses | Domains | Phishing | Legitimate |", "|---|---:|---:|---:|---:|",
    ]
    for name, d in report["split_counts"].items():
        lines.append(f"| {name} | {d['rows']:,} | {d['domains']:,} | {d['phishing']:,} | {d['legitimate']:,} |")
    lines += ["", "The split manifest contains record and registrable-domain fingerprints. "
              "The entire domain stays in one split. Within each training fold, the pipeline learns median "
              "imputation, missing indicators, correlation filtering, univariate feature selection and scaling. "
              "Each algorithm is trained with two settings. A sigmoid calibrator learns on out-of-fold predictions. "
              "The calibrated score is the modelâ€™s estimate under the training distribution. Actual browsing populations can differ.", "",
              f"The validation false-warning budget was {report['validation_false_positive_limit']:.0%}, a starting operating choice. " +
              ("Thresholds maximize balanced accuracy inside that budget. " if manifest["schema_version"]=="linksentry-2" else
               "Thresholds maximize phishing recall inside that budget. ") + "Final holdout accuracy is compared with the 95% target.", "",
              "## Validation comparison", "",
              "| Evidence | Classifier | Threshold | Accuracy | Precision | Recall | F1 | FPR | ROC-AUC |",
              "|---|---|---:|---:|---:|---:|---:|---:|---:|"]
    for row in report["validation_candidates"]:
        m = row["validation"]
        lines.append(f"| {row['arm']} | {row['algorithm']} | {row['threshold']:.3f} | {m['accuracy']:.2%} "
                     f"| {m['precision']:.2%} | {m['recall']:.2%} | {m['f1']:.3f} "
                     f"| {m['false_positive_rate']:.2%} | {m['roc_auc']:.3f} |")
    lines += ["", "## Frozen winners", ""]
    for arm, item in report["selected"].items():
        lines += [f"- **{arm}** uses {item['algorithm']} at threshold {item['threshold']:.4f}."]
    if report.get("ensemble_comparison"):
        lines += ["", "The optional text branch learns from hashed character n-grams in the hostname and query-free "
                  "path. Its regularization and blending weight were selected on out-of-fold training predictions. "
                  "The ensemble was selected per arm on validation balanced accuracy under the same false-warning budget. "
                  "Its calibrated score and threshold can differ from all five numeric classifier decisions."]
    if report.get("test"):
        lines += ["", "| Evidence | TP | TN | FP | FN | Accuracy | Precision | Recall | F1 | FPR | ROC-AUC |",
                  "|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|"]
        for arm, m in report["test"].items():
            c = m["counts"]
            lines.append(f"| {arm} | {c['tp']} | {c['tn']} | {c['fp']} | {c['fn']} "
                         f"| {m['accuracy']:.2%} | {m['precision']:.2%} | {m['recall']:.2%} | {m['f1']:.3f} "
                         f"| {m['false_positive_rate']:.2%} | {m['roc_auc']:.3f} |")
        actual = report["accuracy_target"]
        lines += ["", f"The combined model reached {actual['actual']:.2%} held-out accuracy. "
                  f"The 95% target was {'met' if actual['met'] else 'missed'}. "
                  "The paired prediction file records both scores for every eligible test record."]
        if report.get("test_families"):
            lines += ["", "## Individual classifiers on the frozen holdout", "",
                      "| Classifier | Accuracy | Precision | Recall | FPR |",
                      "|---|---:|---:|---:|---:|"]
            for name,m in report["test_families"].items():
                lines.append(f"| {name} | {m['accuracy']:.2%} | {m['precision']:.2%} | {m['recall']:.2%} | {m['false_positive_rate']:.2%} |")
    else:
        lines += ["", "This candidate was evaluated on validation data. The final holdout remained closed during review."]
    lines += ["", "## Features and operating conditions", "",
              "URL measurements are derived by the same lexical extractor during training and inference. "
              "The combined arm adds archived or observed page-title absence, external favicon, mail form action, "
              "registration age in days, external stylesheet count and abnormal form destination. "
              + ("The second schema adds static hyperlink, media, link-tag, anchor, title and copyright features. "
                 if manifest["schema_version"]=="linksentry-2" else "") +
              "Constant fields and strongly correlated fields are removed inside training. "
              "The active schema and feature order are saved in manifest.json.", "",
              "Page evidence is collected under a bounded deadline in the service. Missing domain age is supported. "
              "An incomplete live page assessment can abstain. The archived benchmark contains precomputed measurements; "
              "its accuracy does not quantify live retrieval failures, response latency or current-web prevalence. "
              "Check the operational test and newer dated evaluation separately.", "",
              "The per-candidate fold scores, chosen hyperparameters, Brier scores and validation permutation importance "
              "are available in metrics.json. Permutation importance measures the validation AUC change when a feature "
              "is shuffled. UI evidence describes observations on the individual page.", ""]
    (folder / "model-card.md").write_text("\n".join(lines), encoding="utf-8")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("release", type=Path)
    render(parser.parse_args().release)
