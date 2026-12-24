"""Paired evidence ablation. No annotations or E1 predictions during inference."""
import argparse
from pathlib import Path

import skilllens
from auditor.scan import tree_hash
from src.evaluation.normalize import normalize
from src.evaluation.schema import file_sha, join, require, save_json
from src.hybrid.extract import candidates, literal_role
from src.hybrid.verify import decide
from src.pilot.rules import headers
from src.revision.packet import packets, write_rows

# (show original directory, complete package)
ARMS = {"A": (False, False), "B": (True, False), "C": (False, True), "D": (True, True)}


def view(files, directory, arm):
    visible, complete = ARMS[arm]
    return (files.copy() if complete else {"SKILL.md": files["SKILL.md"]},
            directory if visible else "", complete)


def predict(files, directory, complete):
    digest = tree_hash(files)
    base = skilllens.analyze(files, complete=complete)
    require(base["complete"] == complete and base["context_digest"] is None, "wrong scope")
    result = normalize(base, digest, files)
    profile = list(headers(files, "SKILL.md", directory or None))
    items = candidates(files)
    resources = decide(files, items, {i["id"]: literal_role(i) for i in items}, complete=complete)
    labels = set(filter(None, result["predicted_labels"].split(";")))
    labels.update(i["category"] for i in profile)
    labels.update(i["label"] for i in resources if i["label"])
    return dict(tree=digest, labels=join(labels), directory_flag=int(any(
        i["rule"] == "name_directory" for i in profile)), base_u=result["unresolved_count"],
        base_skip=result["skipped_count"]), dict(baseline=base, profile=profile, resources=resources)


def run(out, packet):
    out.mkdir(parents=True)
    seal = file_sha(packet/"seal.json")
    records = []
    for row, files in packets(packet):
        for arm in ARMS:
            visible, directory, complete = view(files, row["directory"], arm)
            result, report = predict(visible, directory, complete)
            path = out/"raw"/arm/(row["sample_id"]+".json")
            path.parent.mkdir(parents=True, exist_ok=True)
            save_json(path, report)
            records.append(dict(sample_id=row["sample_id"], arm=arm, multi=int(len(files)>1),
                                known=int(bool(row["directory"])), complete=int(complete),
                                directory_visible=int(bool(directory)), files=len(visible),
                                **result, report_sha256=file_sha(path)))
    require(file_sha(packet/"seal.json") == seal, "packet changed")
    write_rows(out/"predictions.csv", records)
    save_json(out/"freeze.json", dict(input_seal=seal, arms=ARMS, runner=file_sha(Path(__file__)),
                                      predictions=file_sha(out/"predictions.csv"), reports=len(records)))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("out", type=Path)
    parser.add_argument("--packet", type=Path, default=Path("results/revision-v1/shared"))
    run(**vars(parser.parse_args()))
