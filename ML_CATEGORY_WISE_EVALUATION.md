> Historical evaluation of the original binary classifier. A separate multi-label category candidate model was subsequently added in `ml/models/category_model.pkl`; it is fit on 2,739 category-labeled source contracts across 41 category labels and has not received independent category evaluation.
>
> Superseded: the tables below describe the previously saved binary artifacts on the old 699-row holdout. The classifier has since been retrained on the leakage-free split (2,982 train / 785 holdout); current numbers are in `reports/consolidated_model/metrics.json`.

# ML Category-Wise Evaluation

The saved model is binary. It returns **Vulnerable / Secure**, not a vulnerability category. The table below measures whether it flags contracts with a preserved source category as binary vulnerable. A “secure” prediction for a category-positive sample is counted as FN for this binary detection view. Category precision and F1 are not valid category-classification metrics because the model never predicts a category, categories can be multi-label, and cross-category negatives are not established. Source-native category names are kept separate; no taxonomy was merged.

## Category support and Random Forest detection on holdout

| Dataset-native category | Train category samples | Holdout category samples | Predicted Vulnerable | Predicted Secure (FN) | Binary recall |
|---|---:|---:|---:|---:|---:|
| DAppSCAN::SWC-100-Function Default Visibility | 36 | 7 | 5 | 2 | 0.714 |
| DAppSCAN::SWC-101-Integer Overflow and Underflow | 104 | 34 | 29 | 5 | 0.853 |
| DAppSCAN::SWC-102-Outdated Compiler Version | 94 | 19 | 18 | 1 | 0.947 |
| DAppSCAN::SWC-103-Floating Pragma | 73 | 26 | 24 | 2 | 0.923 |
| DAppSCAN::SWC-104-Unchecked Call Return Value | 59 | 15 | 15 | 0 | 1.000 |
| DAppSCAN::SWC-105-Unprotected Ether Withdrawal | 28 | 10 | 10 | 0 | 1.000 |
| DAppSCAN::SWC-106-Unprotected SELFDESTRUCT Instruction | 1 | 2 | 2 | 0 | 1.000 |
| DAppSCAN::SWC-107-Reentrancy | 91 | 23 | 21 | 2 | 0.913 |
| DAppSCAN::SWC-108-State Variable Default Visibility | 22 | 9 | 8 | 1 | 0.889 |
| DAppSCAN::SWC-109-Uninitialized Storage Pointer | 1 | 0 | 0 | 0 | N/A |
| DAppSCAN::SWC-110-Assert Violation | 6 | 1 | 1 | 0 | 1.000 |
| DAppSCAN::SWC-111-Use of Deprecated Solidity Functions | 4 | 3 | 3 | 0 | 1.000 |
| DAppSCAN::SWC-112-Delegatecall to Untrusted Callee | 5 | 3 | 2 | 1 | 0.667 |
| DAppSCAN::SWC-113-DoS with Failed Call | 19 | 5 | 5 | 0 | 1.000 |
| DAppSCAN::SWC-114-Transaction Order Dependence | 58 | 18 | 15 | 3 | 0.833 |
| DAppSCAN::SWC-115-Authorization through tx.origin | 5 | 2 | 1 | 1 | 0.500 |
| DAppSCAN::SWC-116-Block values as a proxy for time | 28 | 8 | 8 | 0 | 1.000 |
| DAppSCAN::SWC-117-Signature Malleability | 3 | 0 | 0 | 0 | N/A |
| DAppSCAN::SWC-118-Incorrect Constructor Name | 0 | 3 | 3 | 0 | 1.000 |
| DAppSCAN::SWC-119-Shadowing State Variables | 16 | 6 | 5 | 1 | 0.833 |
| DAppSCAN::SWC-120-Weak Sources of Randomness from Chain Attributes | 11 | 2 | 2 | 0 | 1.000 |
| DAppSCAN::SWC-121-Missing Protection against Signature Replay Attacks | 3 | 0 | 0 | 0 | N/A |
| DAppSCAN::SWC-122-Lack of Proper Signature Verification | 4 | 1 | 1 | 0 | 1.000 |
| DAppSCAN::SWC-123-Requirement Violation | 9 | 4 | 3 | 1 | 0.750 |
| DAppSCAN::SWC-124-Write to Arbitrary Storage Location | 5 | 0 | 0 | 0 | N/A |
| DAppSCAN::SWC-125-Incorrect Inheritance Order | 2 | 2 | 1 | 1 | 0.500 |
| DAppSCAN::SWC-126-Insufficient Gas Griefing | 7 | 2 | 2 | 0 | 1.000 |
| DAppSCAN::SWC-128-DoS With Block Gas Limit | 63 | 13 | 13 | 0 | 1.000 |
| DAppSCAN::SWC-129-Typographical Error | 7 | 4 | 4 | 0 | 1.000 |
| DAppSCAN::SWC-131-Presence of unused variables | 31 | 10 | 8 | 2 | 0.800 |
| DAppSCAN::SWC-132-Unexpected Ether balance | 2 | 0 | 0 | 0 | N/A |
| DAppSCAN::SWC-133-Hash Collisions With Multiple Variable Length Arguments | 3 | 0 | 0 | 0 | N/A |
| DAppSCAN::SWC-134-Message call with hardcoded gas amount | 6 | 1 | 1 | 0 | 1.000 |
| DAppSCAN::SWC-135-Code With No Effects | 164 | 43 | 36 | 7 | 0.837 |
| SolidiFI-benchmark::Overflow-Underflow | 40 | 9 | 9 | 0 | 1.000 |
| SolidiFI-benchmark::Re+AC0-erntrancy | 5 | 0 | 0 | 0 | N/A |
| SolidiFI-benchmark::Re-erntrancy | 35 | 9 | 9 | 0 | 1.000 |
| SolidiFI-benchmark::TOD | 39 | 10 | 10 | 0 | 1.000 |
| SolidiFI-benchmark::Timestamp-Dependency | 38 | 11 | 11 | 0 | 1.000 |
| SolidiFI-benchmark::Unchecked-Send | 41 | 8 | 8 | 0 | 1.000 |
| SolidiFI-benchmark::Unhandled+AC0-Exceptions | 1 | 1 | 1 | 0 | 1.000 |
| SolidiFI-benchmark::Unhandled-Exceptions | 36 | 11 | 11 | 0 | 1.000 |
| SolidiFI-benchmark::tx.origin | 34 | 15 | 15 | 0 | 1.000 |
| paper1-annotated::access_control | 64 | 18 | 14 | 4 | 0.778 |
| paper1-annotated::arithmetic | 563 | 139 | 128 | 11 | 0.921 |
| paper1-annotated::bad_randomness | 12 | 3 | 3 | 0 | 1.000 |
| paper1-annotated::denial_service | 118 | 35 | 32 | 3 | 0.914 |
| paper1-annotated::front_running | 9 | 4 | 3 | 1 | 0.750 |
| paper1-annotated::reentrancy | 60 | 17 | 17 | 0 | 1.000 |
| paper1-annotated::short_addresses | 1 | 0 | 0 | 0 | N/A |
| paper1-annotated::time_manipulation | 402 | 102 | 94 | 8 | 0.922 |
| paper1-annotated::unchecked_low_calls | 184 | 51 | 50 | 1 | 0.980 |
| smartbugs-curated::access_control | 15 | 3 | 2 | 1 | 0.667 |
| smartbugs-curated::arithmetic | 10 | 5 | 3 | 2 | 0.600 |
| smartbugs-curated::bad_randomness | 6 | 2 | 2 | 0 | 1.000 |
| smartbugs-curated::denial_of_service | 4 | 2 | 2 | 0 | 1.000 |
| smartbugs-curated::front_running | 3 | 1 | 0 | 1 | 0.000 |
| smartbugs-curated::other | 3 | 0 | 0 | 0 | N/A |
| smartbugs-curated::reentrancy | 24 | 7 | 7 | 0 | 1.000 |
| smartbugs-curated::short_addresses | 1 | 0 | 0 | 0 | N/A |
| smartbugs-curated::time_manipulation | 4 | 1 | 1 | 0 | 1.000 |
| smartbugs-curated::unchecked_low_level_calls | 41 | 11 | 10 | 1 | 0.909 |

Category records can overlap when a contract has multiple findings; row totals are not additive. Training category samples show the known category support in the current training partition; they are not category-prediction outcomes.

## Meaning and limits

- The table contains categories with at least one annotated holdout sample; absent categories have no holdout estimate.
- “TP” and “FN” for a category mean only “binary vulnerable prediction” versus “binary secure prediction” among samples whose source annotation carries that category.
- No category-wise precision, F1, specificity, or multiclass/multilabel accuracy is reported. The ground truth does not say every other category is absent, and the saved model has no category output.
- Taxonomies differ by source. For example, Paper 1 category tags, DAppSCAN SWC labels, SolidiFI injection classes and SmartBugs Curated benchmark labels remain source-qualified.
- Positive-only categories can support a binary detection recall estimate on that cohort only; they cannot establish false-positive behavior.
- Model target is source-reported vulnerability-related status; an ML prediction is not exploit validation or a final exploitability verdict.

## Data

Per-category source strings, train/test support, and binary outcomes are available in `reports/ml_evaluation_audit/ML_EVALUATION_SUMMARY.json`.
