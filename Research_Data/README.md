# Research data

The CSV files use UTF-8, comma-separated fields and one header row. JSONL has one JSON object per line. Treat identifiers as strings. Empty cells denote absent fields. Semicolons within fields separate sets of labels or linked IDs. Hashes are lowercase hexadecimal. Run the replication from the parent directory after extracting all three archives.

## Seven defect classes

Assign the constraint that fails. Separate the existence of a target, the way it is called and the moment it is needed.

| Code | Constraint | Evidence needed for a positive finding |
| --- | --- | --- |
| T1 | Structure and loading | An entry violates a stated format or field rule. A name mismatch needs the original root directory. |
| T2 | Resource delivery | An explicit obligation to ship a target and a complete directory listing establish its absence. |
| T3 | Interface and use | A concrete invocation or data exchange conflicts with a same-version script or schema. |
| T4 | Workflow | A reachable step violates a dependency or ordering constraint under stated conditions. |
| T5 | Factual claims | A claim about a name, target, field or value conflicts with same-version evidence. |
| T6 | Discovery and triggering | A trigger or routing requirement and evidence linking the failure to the Skill are available. |
| T7 | Permissions and safeguards | A specific action violates an applicable authorization or safeguard. Risk in a document and observed execution require different evidence. |

A missing script in an entry-only view leaves the interface check unresolved. A missing file in a complete package supports T2 only when distribution of the file is required. A misnamed reference to an identifiable existing file can instead support T5.

## History

| File | Unit and interpretation |
| --- | --- |
| `history/screening.csv` | 1,197 candidates. The three selection conditions are confirmed status, E2 or E3 evidence, and Skill scope. `included` records the original screening decision. |
| `history/events.csv` | 806 selected events in 108 repositories. Join `event` to the screening file. `primary` is the retained class. `other` records the comparison class or PENDING or EXCLUDED. The 413 paired labels support the disagreement figure. |
| `history/snapshots.csv` | Eight repository pairs with parent and repaired tree digests. Pair identifiers are local to this file and the targets file. |
| `history/targets.csv` | Eleven hashed target paths in eight groups. A T5 reference also requires the expected alternative path. The replay uses version-specific reference decisions. In particular, G01 and G02 were reclassified as T5 for replay after examining target identity. |
| `history/earlier.csv` | Archived earlier decisions for 1,231 candidates. Only status and the recorded set of classes survive this export. |
| `history/annotations.csv` | The same 1,231 record IDs, with two source sheets and final adjudication. `a_*` and `b_*` refer to source sheets. `final_*` is the later decision. `repository` groups the final records. `full_revision` is a group ID for a repository and a complete 40-digit hexadecimal revision. Incomplete revisions are blank. |
| `history/bindings.csv` | One row per final positive, linked by `record`. `unique` requires a repository, parent revision and unambiguous directory match. `unmatched` means repository or parent missing, and `ambiguous` means the path was unresolved. `agreement_flag` requires identical status, primary and secondary classes in all three records. |

For the expanded annotation distribution, count one primary class per confirmed record. Pending, excluded, out-of-scope and satisfied records remain distinct. Only records marked defective by both source sheets enter the conditional class agreement. Shared candidate information can affect agreement. The early screening and expanded annotation series overlap in purpose and must be analysed separately.

The historical paired comparison uses all 320 uniquely linked positives. Collect both structured categories and deduplicate by package and category to obtain 275 pairs from 273 packages. The stricter agreement subset overlaps these records. The pairing establishes a snapshot link. It does not independently confirm causation at a particular line.

## Development packages

- `packages/manifest.csv` lists 527 package IDs with pseudonymous repository and revision groups, visibility of the root directory, and tree and ZIP digests. The repository aliases here are scoped to the package set.
- `packages/reference.csv` contains 250 known-positive package and class pairs. Other pairs have incomplete verification. A detector alert outside this list can still be valid.
- `packages/entry_reference.csv` gives a separate entry-profile assessment. `I` means a violation and `V` means the checked profile was satisfied. Its broader field checks use their own reference.
- `packages/cases.jsonl` contains 33 controlled pairs. Each array holds a target class, case ID, normal file map, mutant file map and analyzer options. These are authored templates used during development. Some normal inputs repeat. The analyzer reads the strings as data.

## Development calls

`calls/locations.jsonl` fixes the 1,583 Python invocations by Git blob, repository digest, starting line and inclusive end line. The script field identifies the original script object where available. The reason field comes from initial extraction and allows the reader to check missing inputs. The scoring key is (blob, starting line). `calls/cache_objects.txt` lists the 57 Git blob IDs used to restrict eligible cache content. One object may support several calls.

## Holdout and review

`split/plan.json` identifies four inclusive byte ranges of the full GitSkills release. `split/audit.json` records checksums, screening counts and the pre-evaluation state. The test set was subsequently scored. The original status string preserves the time of freezing. All `dev_*.txt` files are exclusion lists. The checking script verifies repository, blob and normalized text separation. The historical near-duplicate check used a Jaccard threshold of 0.80 on five-word shingles. The excluded development texts are omitted.

`split/holdout.csv` has 6,322 rows. The zero-based position after the header is the document ID in the results. A repository hash, entry Git blob, normalized content hash, path hash, block and SQLite row ID identify a record. Physical sampling and one entry per repository limit extrapolation to the entire dataset.

`review50/sample.csv` assigns S01 through S50. Hash the UTF-8 bytes of the seed in `review50/seed.txt` after trimming whitespace, a slash and the entry Git blob ID. Sort all holdout rows by the resulting SHA-256 digest in ascending order and take the first 50 without replacement.

| File | Meaning |
| --- | --- |
| `review50/a.csv` and `b.csv` | Two preliminary label sheets. A and B are file aliases local to this sample. |
| `review50/merged.csv` | Supplied combined labels used in the paper. This sheet is read directly. A union or majority vote would give a different procedure. |
| `review50/coverage.csv` | Companion-file counts and verification coverage for each sample. The counts can include directory listings with incomplete content. |
| `review50/objects.csv` | 105 verified companion-file occurrences, including 28 Python files. The last field records overlap with the development script list. |

Each cell is `1` for a positive label, `0` for a negative label, `U` for unresolved, or `NA` for inapplicable. Keep the four values distinct. Preliminary notes included provisional judgments. The available records do not establish independent blinded completion or a cell-by-cell adjudication procedure. The release preserves the supplied labels and omits identifiable free text.

The sample has 29 documents with one or more positive labels. There are 52 positive document–class combinations. The class chart uses the latter denominator. For T1 this is 13/52 of positive labels and 13/50 of reviewed documents. The 50 documents were drawn from the holdout and are already part of its 6,322 entries.

## Privacy and reuse

Names, account identifiers, private paths, workbook metadata, source links in review notes, and free-text comments have been removed. Repository aliases and revision group IDs are local to their tables. Public Git object and content identifiers retain traceability and can link back to public material. This is a pseudonymized research export. Underlying third-party material remains subject to its original terms.
