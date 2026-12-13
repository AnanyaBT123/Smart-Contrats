# Analyst Review and Confirmed Feedback Learning

## Workflow

1. A Solidity upload, pasted contract, demo contract, or selected wallet sample runs through static analysis, feature extraction, binary ML prediction, and the available dynamic harness.
2. The app persists the source, SHA-256, features, scanner output, ML probability, dynamic trace, and initial evidence classification in `data/security_feedback.sqlite3`.
3. `Detected Vulnerabilities` displays prior cases across app restarts. The analyst reviews the source, scanner locations, evidence, category, and chooses `CONFIRMED_EXPLOITABLE`, `REFUTED`, or `UNDETERMINED`.
4. Refuted and undetermined cases remain in the review database and are excluded from training. A confirmed case is compared with the base feature dataset and already confirmed examples using category plus the current eight binary-model features. Existing signatures are not added again.
5. A confirmed, new signature is stored separately as a positive training example. Both existing binary models are retrained from the unchanged `datasets/contract_features.csv` plus active confirmed examples, then model files are replaced from a staging directory. A later review that changes a confirmed case to refuted or undetermined deactivates it and rebuilds the models without that example.

## Data boundaries and limits

- Original downloaded and normalized datasets are not modified by this workflow.
- The SQLite feedback database is runtime data and is ignored by Git.
- The active ML model predicts only vulnerable versus secure. It does not learn or emit vulnerability-category predictions.
- “Known pattern” is currently an operational signature: normalized vulnerability category plus the model's eight extracted features. It is not semantic exploit equivalence, bytecode equivalence, or proof that two exploits are the same.
- The current dynamic harness exercises reentrancy only. For other categories, the app records that dynamic testing was not applicable and uses `UNDETERMINED` as the initial verdict. Its feature-driven Python simulation is displayed as simulation evidence and cannot automatically confirm or refute a finding.
- Wallet payments and transfers remain educational simulations; no funds are moved.
- Training follows an explicit human verdict. The initial automated classification never trains the model.

## Runtime files

- Feedback database: `data/security_feedback.sqlite3`
- Fixed consolidated training partition: `datasets/consolidated/train_features.csv`
- Existing model artifacts: `ml/models/logistic_regression.pkl` and `ml/models/random_forest.pkl`
