> Historical evaluation of the original binary classifier. A separate multi-label category candidate model was subsequently added in `ml/models/category_model.pkl`; it is fit on 2,739 category-labeled source contracts across 41 category labels and has not received independent category evaluation.
>
> Superseded: the tables below describe the previously saved artifacts on the old 699-row holdout. The classifier has since been retrained on the leakage-free split (2,982 train / 785 holdout); current numbers are in `reports/consolidated_model/metrics.json`.

# ML Source-Wise Evaluation

Evaluation uses the existing saved model artifacts against the existing 699-row holdout; nothing was fit or retrained. “Source-wise” means selecting holdout records carrying that source membership. It is not a dataset-independent holdout: every source was represented in model training, DAppSCAN project folders cross splits, and the selected cohorts are not all class-balanced. Memberships overlap.

## Random Forest

| Source membership | N | Positive / negative | Accuracy | Precision | Recall | F1 | FPR | ROC-AUC | TN | FP | FN | TP |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| paper1-annotated | 420 | 304 / 116 | 0.783 | 0.807 | 0.921 | 0.860 | 0.578 | 0.806 | 49 | 67 | 24 | 280 |
| DAppSCAN | 205 | 205 / 0 | 0.883 | 1.000 | 0.883 | 0.938 | N/A | N/A | 0 | 0 | 24 | 181 |
| SolidiFI-benchmark | 74 | 74 / 0 | 1.000 | 1.000 | 1.000 | 1.000 | N/A | N/A | 0 | 0 | 0 | 74 |
| smartbugs-curated | 32 | 32 / 0 | 0.844 | 1.000 | 0.844 | 0.915 | N/A | N/A | 0 | 0 | 5 | 27 |

## Logistic Regression

| Source membership | N | Positive / negative | Accuracy | Precision | Recall | F1 | FPR | ROC-AUC | TN | FP | FN | TP |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| paper1-annotated | 420 | 304 / 116 | 0.702 | 0.857 | 0.707 | 0.775 | 0.310 | 0.732 | 80 | 36 | 89 | 215 |
| DAppSCAN | 205 | 205 / 0 | 0.493 | 1.000 | 0.493 | 0.660 | N/A | N/A | 0 | 0 | 104 | 101 |
| SolidiFI-benchmark | 74 | 74 / 0 | 1.000 | 1.000 | 1.000 | 1.000 | N/A | N/A | 0 | 0 | 0 | 74 |
| smartbugs-curated | 32 | 32 / 0 | 0.625 | 1.000 | 0.625 | 0.769 | N/A | N/A | 0 | 0 | 12 | 20 |

## Interpretation

- Paper 1 is the only source membership containing both positive and negative holdout samples; its precision, recall, F1, FPR, ROC-AUC and confusion matrix are interpretable for its mixed cohort, subject to exact/normalized and source-family leakage noted in the leakage audit.
- DAppSCAN, SolidiFI and SmartBugs Curated holdout memberships are positive-only. Their displayed accuracy/recall/F1 are positive-class detection rates. Precision is mechanically 1.0 because there are no known negatives, and FPR/ROC-AUC are undefined; do not interpret these as strong precision or balanced evaluation.
- Each source was included in training; exact hashes are withheld, but these are not source-wise independent datasets. The results cannot support claims about generalization to an unseen dataset.
- The reported target is “vulnerability-related condition reported by a source dataset”, not exploitability. SolidiFI labels injected bugs; DAppSCAN labels audit findings; Curated labels benchmark categories.

## Recommended independent tests

Use a source-out protocol with the selected dataset fully excluded from training, and deduplicate by normalized contract plus project/repository family before splitting. A final test cohort should remain untouched during feature/model selection. Report each source separately and make class-coverage limits explicit.
