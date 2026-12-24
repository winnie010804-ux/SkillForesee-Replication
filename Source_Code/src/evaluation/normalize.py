"""Convert a complete v0.6.0 JSON report into one sample-level prediction."""

from collections import Counter, defaultdict

from auditor import reporting, scan

from .schema import CLASSES, digest_ok, join, require


def normalize(report, expected_tree, files=None):
    """Retain all states per class. Only matching T verdicts count as alerts."""
    try:
        return _normalize(report, expected_tree, files)
    except (KeyError, TypeError, AttributeError, IndexError) as error:
        raise ValueError(f"malformed SkillLens report: {error}") from error


def _normalize(report, expected_tree, files):
    require(report["version"] == "0.6.0", "unexpected detector version")
    require(digest_ok(expected_tree) and report["tree_digest"] == expected_tree,
            "report tree_digest mismatch")
    require(set(report["checks"]) == set(CLASSES), "missing check configuration")
    if files is not None:
        require(scan.tree_hash(files) == expected_tree and report["files"] == len(files),
                "snapshot changed during analysis")
    require(all(isinstance(report[k], list) for k in
                ("events", "omitted", "action_events", "unread", "excluded", "skipped")),
            "expected full report arrays")
    checks = report["events"] + report["omitted"]
    reporting.validate_events(checks)
    levels = {"conditional_risk": set(), "static_failure": set(), "supplied_observation": set()}
    by_event, states, alerts = defaultdict(set), defaultdict(set), defaultdict(set)
    counts = Counter()
    joint_u = 0
    for index, check in enumerate(checks):
        cat, verdict, event = check["category"], check["verdict"], check["event_id"]
        status = "I" if verdict in CLASSES else verdict
        require(status == check["status"] and digest_ok(event, 24), "invalid check state or event")
        require((status in ("SKIP", "NA")) == (index >= len(report["events"])),
                "incorrect omitted check")
        by_event[event].add(check["id"])
        states[cat].add(status)
        counts[status] += 1
        if cat == "joint" and status == "U":
            joint_u += 1
        if status == "I":
            levels[check["evidence_level"]].add(cat)
            alerts[event].add(cat)
        if files is not None:
            for anchor in check["evidence"]:
                data = files[anchor["file"]]
                require(scan.sha(data) == anchor["sha256"], "evidence file hash mismatch")
                require(anchor["line"] <= max(1, len(data.splitlines())), "invalid evidence line")
    require(len(by_event) == len(report["action_events"]), "inconsistent action count")
    for action in report["action_events"]:
        event = action["id"]
        require(set(action["check_ids"]) == by_event.pop(event)
                and sorted(alerts.get(event, ())) == action["labels"], "inconsistent action")
    order = ("I", "U", "SKIP", "V", "NA")
    coverage = {c: [s for s in order if s in states[c]] or ["NO_CANDIDATE"] for c in CLASSES}
    require(all(set(coverage[c]) == set(report["coverage"][c]) for c in CLASSES),
            "coverage disagrees with atomic checks")
    status = next((s for s in order if counts[s]), "NO_CANDIDATE")
    return dict(
        predicted_status=status,
        predicted_labels=join(c for c in CLASSES if "I" in states[c]),
        predicted_event_ids=join(alerts),
        unresolved_count=counts["U"], skipped_count=counts["SKIP"], na_count=counts["NA"],
        joint_unresolved_count=joint_u,
        conditional_labels=join(levels["conditional_risk"]),
        static_labels=join(levels["static_failure"]),
        observed_labels=join(levels["supplied_observation"]),
        **{c: "|".join(coverage[c]) for c in CLASSES},
    )
