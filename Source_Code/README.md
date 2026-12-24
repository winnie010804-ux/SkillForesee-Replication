# Reproducing SkillForesee

Use Python 3.12. The reference environment used CPython 3.12.16. From the parent of the three extracted directories, run the commands below. Use normal Python mode with assertions enabled. All programs operate on local files. The default check uses only the standard library. Results are written to `reproduced/` and can be regenerated in place.

```sh
python3 -B Source_Code/reproduce.py
```

This checks all three manifests, scores the saved predictions against the released labels, repeats the 50-document draw and compares the generated tables with the reference CSVs. For a second level of replication, install the listed dependencies into an isolated environment and run the numerical and analyzer tests.

```sh
python3 -m venv .venv
. .venv/bin/activate
python -m pip install -r Source_Code/requirements.txt
python -B Source_Code/reproduce.py --bootstrap --fixtures
```

The installation needs access to the packages or a local wheel cache. The checks run offline. `--bootstrap` uses NumPy to repeat the 10,000 repository draws. `--fixtures` runs 14 unit tests, checks 66 normal and mutant inputs, and compares 264 module and case combinations. The fixtures are the only fully distributed package inputs. Scripts in the analyzed material are processed statically.

## Code map

| Location | Purpose |
| --- | --- |
| `analysis.py` | Screening, agreement, class counts, known-positive and alert counts, paired tests, call transitions, holdout matching and review scoring |
| `bootstrap.py` | Per-repository resampling and sensitivity to removing one repository. The main runner supplies an isolated working folder. |
| `t3/` and `run_calls.py` | Markdown extraction, contract analysis, template and cross-file handling, independent argument parsing and ablations |
| `run_entry.py` | Three entry checks on the 50 development documents with an original call decision |
| `run_packages.py`, `paired.py`, `module_arms.py` and `baselines.py` | Controlled cases, package views, module settings and baselines |
| `engines/`, `scripts/` and `src/` | Three frozen package code paths and the shared package reader, rule helpers and result normalization |
| `history/` | Historical resource replay, with late comparison to target digests |
| `split/` and `run_holdout.py` | Physical sample selection, frozen manifest validation and two document-only passes |
| `figures/` | Seven editable standalone XeLaTeX sources for the paper figures |

The detector implementation uses its development name SkillLens. Some literal rules, diagnostic messages and packet validation strings preserve their original language. The study-facing documentation and table labels are in English.

## Optional reruns with the public development sample

Use `agent_skills_sample.db` from the [GitSkills sample snapshot](https://github.com/giuseppedestefanis/gitskills-sample/tree/fff3df93beeee51a5444450891751f143e38da3e). Place a copy in the working directory or replace the filename below with a local path. The expected SHA-256 is `683888c923a51952fb66f83f21351ed5bf1127ddddf380e517592ae27c367658`. The snapshot has 29,786 occurrences and 13,000 distinct entry blobs.

```sh
python -B Source_Code/run_calls.py agent_skills_sample.db
python -B Source_Code/run_entry.py agent_skills_sample.db
python -B Source_Code/cache_index.py agent_skills_sample.db > cache_locations.csv
```

Without a cache, the first command checks the original and extended methods on the original sample, including the 21 parser checks. Both restored columns in this run use only locally available evidence. The archived restored results are evaluated only when `--cache` is present. The second command checks the three entry assessments. The third writes candidate public object URLs and file names, without contacting external services.

For the restored comparison, provide a directory of Git blob API JSON responses named `<object-id>.json` with base64 content. The server may no longer provide every historical object. Only the 57 recorded IDs are considered. The reader verifies the Git object identity against the same-version sibling path. A mismatch fails the comparison.

```sh
python -B Source_Code/run_calls.py agent_skills_sample.db --cache cache
```

## Optional reruns with GitSkills 1.0.0

Obtain `agent_skills_release.db` from [GitSkills 1.0.0](https://doi.org/10.5281/zenodo.21875637). Use the exact 44,388,249,600-byte release. The reader seeks directly to the four 32 MiB regions recorded in `Research_Data/split/plan.json`. It also accepts a directory of four exact binary ranges named `block0` through `block3` in plan order.

```sh
python -B Source_Code/split/verify.py
python -B Source_Code/split/verify.py agent_skills_release.db
python -B Source_Code/run_holdout.py base agent_skills_release.db
python -B Source_Code/run_holdout.py current agent_skills_release.db
```

The first check needs only the release files in these archives. The second additionally checks block hashes and all document identities. Each remaining command extracts, analyzes and compares every retained document, including skip and unresolved outcomes. `complete=False` and `fresh=False` restrict inputs to the entry. Policy results are stored separately.

`split/plan.py` emits the original range plan. `split/freeze.py` and `near.cpp` record the selection implementation for inspection. Recreating the original similarity exclusion from scratch requires the development corpus, including `dev.norm` and the original development inventory. The reusable entry point for the frozen selection is `split/verify.py`.

## Optional reruns with separately held historical inputs

The repository snapshots and package source trees are third-party material. Their digests and predictions are in the release. The following commands apply when the exact corresponding archives are available.

```sh
python -B Source_Code/history/check.py snapshots
python -B Source_Code/run_packages.py early shared
python -B Source_Code/run_packages.py current shared
```

`snapshots/` holds the 16 historical ZIPs. The reader verifies the tree digests before testing the 11 hashed target paths. The sealed `shared/` directory contains exactly `inputs.csv`, `rules.json`, `seal.json` and `packages/` with 527 ZIPs named by package ID. See `src/revision/packet.py` for the original directory and seal format. Early mode replays the figure and historical paired methods. Current mode checks the updated views, baselines and package ablations. Prediction checks cover semantic fields, independently of stored report hashes.

## Figure sources

Use XeLaTeX with TikZ, standalone, fontspec, Font Awesome 5 and TeX Gyre Termes. Compile individual sources from a disposable directory after copying them there. For example, run `xelatex -no-shell-escape review50.tex`. The figure sources contain fixed plotting values from the manuscript. The independent numerical checks regenerate the corresponding CSV tables. Precompiled figures are in `Experimental_Results/figures/`.
