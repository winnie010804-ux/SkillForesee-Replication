# SkillForesee

Replication materials for **SkillForesee: Defect Types, Evidence Requirements, and Pre-Execution Detectability in Agent Skills**.

## Start here

From a clean checkout with Python 3.12, run

```sh
python3 -B Source_Code/reproduce.py
```

This offline check uses the standard library. It verifies the three file manifests, recomputes 18 tables from the released records and archived predictions, and compares them with [reference tables](Experimental_Results/tables). Outputs go to `reproduced/`. Keep assertions enabled and preserve file bytes when checking out.

For the analyzer tests, controlled pairs and 10,000 repository bootstrap draws, run

```sh
python3 -m venv .venv
. .venv/bin/activate
python -m pip install -r Source_Code/requirements.txt
python -B Source_Code/reproduce.py --fixtures --bootstrap
```

See [rerun instructions](Source_Code/README.md) for the GitSkills snapshots, filtering and additional inputs needed to repeat inference. The offline check does not download repositories or regenerate the original annotations. Some historical trees and cached scripts are held separately.

## Trace the paper's results

| Question | Input in Research_Data | Tables in Experimental_Results/tables |
|---|---|---|
| Which revisions were confirmed? | [GitHub revision labels](Research_Data/history/annotations.csv), 1,231 candidates, 867 confirmed | agreement, adjudication, taxonomy |
| Where did earlier labels differ? | [Early events](Research_Data/history/events.csv), 413 paired labels | disagreements |
| What can be detected before execution? | [Package references](Research_Data/packages/reference.csv), 250 positives, including 240 T1 | baselines, controlled_pairs, package_evidence |
| What changes with script access? | [Call locations](Research_Data/calls/locations.jsonl), 1,583 calls | call_arms, conflict_checks, new_decisions, unresolved |
| What transfers to held-out entries? | [Split](Research_Data/split/holdout.csv), 6,322 documents | holdout |
| What did reviewers find? | [GitSkills review](Research_Data/review50), 50 of those documents | review_draw, review_counts, review_labels |

The GitHub revision sheets map to a, b and final columns. The GitSkills labels are separate files a.csv, b.csv and merged.csv. Use the supplied decisions in each series. Do not combine the two populations or interpret 52 positive document–class pairs as 52 documents. See the [data dictionary](Research_Data/README.md) for missing values, evidence limits and identifier scope.

The release omits raw workbooks, reviewer notes and personal identifiers. Public object hashes may allow linkage to source material. Additional analyses and plots are supplied for audit and may differ from the paper in scope or layout.
