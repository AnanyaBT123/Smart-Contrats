# Category tagger

The app's existing binary Vulnerable/Secure model is retained. The new category
tagger is an additional multi-label model trained from source-backed category
annotations in Paper 1 Annotated, DAppSCAN, SolidiFI, and SmartBugs Curated.
It reads Solidity source text and returns category candidates with model scores.
The UI displays these as candidates, not confirmed
vulnerabilities.

The binary model still makes the Vulnerable/Secure decision. The category
tagger is fit only on 2,739 source-backed records with reported vulnerability
categories; the 597 secure records are not category examples. It distinguishes
among reported tags, not vulnerable from secure.

Train the category model after preparing the consolidated source registry:

```powershell
python -m ml.train_category_model
```

This writes `ml/models/category_model.pkl` and its metadata. The active binary
model artifacts are not overwritten. Every category observed in the eligible
source annotations is retained; the metadata records support counts so
single-example categories are not mistaken for well-learned classes.

SmartBugs Wild is preserved but has no vulnerability-category ground truth.
SCONE-bench has exploit labels but its downloaded records do not include the
target Solidity source needed by this source-text model. Neither dataset is
assigned invented labels or included in supervised category fitting. Adding
them requires labeled Wild contracts and source code linked to SCONE exploit
records.

Category vocabularies remain dataset-specific except for obvious aliases such
as spelling variants of reentrancy. Category scores are not calibrated
probabilities. Annotation coverage is incomplete, and category absence is
treated as a negative during one-vs-rest fitting, which can introduce label
noise. Outputs are candidate tags to review alongside static analysis. A tag
is not an exploitability verdict. The current binary model also has known
false positives; manual inference on the secure vault sample returned a
vulnerable prediction and a reentrancy candidate. Do not treat candidate tags
as validated vulnerability findings until independent category evaluation is
completed.
