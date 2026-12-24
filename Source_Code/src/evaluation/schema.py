"""CSV contracts shared by the runner and external evaluation."""

import csv
import hashlib
import json
import re
from datetime import datetime
from pathlib import Path

from auditor.reporting import CLASSES
from skilllens import unique_keys

IDENTITY = ("sample_id", "repository_url", "commit_sha", "skill_path")
GROUPS = ("real_failure", "verified_normal")
INPUT = IDENTITY + (
    "source_group", "snapshot_status", "input_path", "input_sha256",
    "ground_truth_version", "eligible_experiments", "exclusion_reason", "loaded_at_utc",
)
OUTCOME = (
    "predicted_status", "predicted_labels", "predicted_event_ids", "unresolved_count",
    "skipped_count", "na_count", "joint_unresolved_count", "conditional_labels",
    "static_labels", "observed_labels",
) + CLASSES
PREDICTION = IDENTITY + (
    "source_group", "run_id", "experiment_id", "detector_version", "detector_commit",
    "data_manifest_version", "ground_truth_version", "config_id", "config_sha256",
    "expected_input_sha256", "input_sha256", "context_sha256", "run_status", "run_started_at_utc",
    "run_duration_ms", "raw_report_path", "raw_report_sha256", "log_path", "error_message",
) + OUTCOME


def require(ok, message):
    if not ok:
        raise ValueError(message)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def file_sha(path):
    return sha(Path(path).read_bytes())


def digest_ok(value, length=64):
    return bool(re.fullmatch(r"[0-9a-f]{" + str(length) + "}", value))


def reject_constant(value):
    raise ValueError(f"non-finite number: {value}")


def read_json(path):
    data = json.loads(Path(path).read_text(encoding="utf-8-sig"), object_pairs_hook=unique_keys,
                      parse_constant=reject_constant)
    require(isinstance(data, dict), f"{path}: expected an object")
    return data


def save_json(path, data):
    with Path(path).open("x", encoding="utf-8") as out:
        json.dump(data, out, indent=2, sort_keys=True, ensure_ascii=False, allow_nan=False)
        out.write("\n")


def save_csv(path, fields, rows):
    with Path(path).open("x", newline="", encoding="utf-8") as out:
        writer = csv.DictWriter(out, fields, lineterminator="\n")
        writer.writeheader()
        writer.writerows(rows)


def read_csv(path, required):
    with Path(path).open(encoding="utf-8-sig", newline="") as stream:
        reader = csv.DictReader(stream, strict=True)
        fields = reader.fieldnames or []
        missing = sorted(set(required) - set(fields))
        require(not missing, f"{path}: missing columns {missing}")
        require(len(fields) == len(set(fields)) and all(fields), f"{path}: invalid header")
        rows = {}
        for row in reader:
            where = f"{path}:{reader.line_num}"
            require(None not in row and None not in row.values(), f"{where}: invalid row width")
            sid = row["sample_id"]
            require(sid.strip() and sid == sid.strip(), f"{where}: invalid sample_id")
            require(sid not in rows, f"{where}: duplicate sample_id {sid}")
            rows[sid] = row
        return rows


def validate_identity(row):
    sid = row["sample_id"]
    require(all(row[k].strip() for k in IDENTITY), f"{sid}: missing identity")
    require(digest_ok(row["commit_sha"], 40), f"{sid}: expected full commit_sha")


def check_utc(value):
    dt = datetime.fromisoformat(value.replace("Z", "+00:00"))
    require(dt.utcoffset() is not None and dt.utcoffset().total_seconds() == 0, "expected UTC")


def labels(value, *, allow_empty=False):
    parts = value.split(";") if value else []
    require(parts or allow_empty, "empty label set")
    require(len(parts) == len(set(parts)) and set(parts) <= set(CLASSES),
            f"expected distinct T1-T7 labels: {value!r}")
    return set(parts)


def join(values):
    return ";".join(sorted(set(values)))
