# Consolidated training corpus

This directory contains derived artifacts. The six downloaded repositories and
their existing normalized manifests are read-only inputs.

Rebuild the provenance registry, feature matrix, and deterministic grouped split:

```powershell
python -m ml.consolidate_datasets
```

Fit and evaluate the app's consolidated binary models on the fixed split:

```powershell
python -m ml.train_consolidated
```

The registry keeps source-specific annotations and label semantics. It includes
all normalized records from Paper 1, DAppSCAN, SolidiFI, SCONE-bench, SmartBugs
Wild, and SmartBugs Curated. It does not turn missing labels into secure labels.
Only source-backed records with an interpretable binary label are used for
supervised training. Byte-identical sources are merged before a deterministic
80/20 split grouped by comment/format-insensitive source identity and DAppSCAN
project folder; records with conflicting binary labels are excluded from the
model matrix and remain in the registry with an exclusion reason. SCONE
confirmed-exploit cases with recovered verified target source enter binary
positive training, while their missing vulnerability categories remain unknown.

The binary target means “a vulnerability-related condition was reported by a
source dataset.” It is not a vulnerability-category or exploitability verdict.
SmartBugs Wild remains unlabeled and is used only for category-model TF-IDF
document-frequency adaptation. SCONE cases without recovered verified source
remain metadata-only; neither receives fabricated category labels.
