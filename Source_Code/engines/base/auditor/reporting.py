"""Stable atomic checks, action grouping and mutually exclusive reporting bases."""

import json
from collections import Counter, defaultdict

from . import scan

CLASSES = tuple("T" + str(i) for i in range(1, 8))
GROUPS = CLASSES + ("joint",)
# 'joint' has no single established category. Do not charge it to all three.
JOINT_CATEGORY = {
    "bundled_path_present": "T2",
    "required_and_absent": "T2",
    "cross_document_identity": "T5",
    "metadata_identity": "T5",
    "identity_unproven": "T5",
    "guard_before_read": "T4",
    "guard_unresolved": "T4",
    "guard_bypassed": "T4",
    "partial_plan": "T4",
    "missing_guard": "T4",
    "write_precedes_read": "T4",
    "initial_state": "T4",
    "guarded_generation": "T4",
    "read_before_production": "T4",
    "separate_timelines": "T4",
}
CONFLICT = {
    "bundle_conflict",
    "responsibility_conflict",
    "context",
    "identity_unproven",
    "guard_unresolved",
    "separate_timelines",
}


def digest(value):
    return scan.sha(
        json.dumps(
            value, sort_keys=True, ensure_ascii=True, separators=(",", ":"), allow_nan=False
        ).encode()
    )


def point(files, path, line, reason, column=1):
    return dict(file=path, line=line, column=column, reason=reason, sha256=scan.sha(files[path]))


def atom(
    skill,
    target,
    category,
    verdict,
    rule,
    scope,
    evidence,
    reason,
    missing="",
    *,
    action=None,
    detail=None,
    applicability=None,
    conflict=False,
    **extra,
):
    """NA is proved irrelevant. SKIP preserves an unexamined candidate."""
    if applicability is None:
        applicability = {"NA": "not_applicable", "SKIP": "unassessed"}.get(verdict, "applicable")
    if verdict == "U":
        gate = (
            "conflict"
            if conflict or rule in CONFLICT
            else ("applicability_unknown" if applicability == "unknown" else "evidence_missing")
        )
    else:
        gate = {"V": "verified", "NA": "not_applicable", "SKIP": "skipped"}.get(verdict, "refuted")
    first = evidence[0]
    source = dict(file=first["file"], line=first["line"], column=first.get("column", 1))
    return dict(
        skill=skill or ".",
        target=target,
        category=category,
        verdict=verdict,
        rule=rule,
        scope=scope,
        evidence=evidence,
        reason=reason,
        missing=missing,
        alternative="",
        advice="",
        applicability=applicability,
        gate_reason=gate,
        gate_detail=detail or rule,
        action=action or rule,
        location=source,
        **extra,
    )


def from_joint(row):
    rule = row["rule"]
    category = JOINT_CATEGORY.get(rule, "joint")
    ev = row["evidence"]
    primary = next((p for p in ev if p["reason"] in ("read", "contradicting_reference")), ev[0])
    check = atom(
        row["skill"],
        row["target"],
        category,
        row["verdict"],
        rule,
        row["scope"],
        ev,
        row["reason"],
        row["missing"],
        action="resource_access",
        applicability="unknown" if category == "joint" else "applicable",
    )
    check.update(
        advice=row["advice"],
        alternative=row["alternative"],
        location=dict(file=primary["file"], line=primary["line"], column=1),
    )
    return check


def validate_events(rows):
    ids = set()
    for row in rows:
        state, gate, category = row["verdict"], row["gate_reason"], row["category"]
        expected = {
            "V": {"verified"},
            "U": {"conflict", "applicability_unknown", "evidence_missing"},
            "NA": {"not_applicable"},
            "SKIP": {"skipped"},
        }
        if category not in GROUPS or gate not in expected.get(state, {"refuted"}):
            raise ValueError("inconsistent check category or gate")
        if state not in expected and (state != category or state not in CLASSES):
            raise ValueError("violation must be a single matching category")
        applicable = {
            "SKIP": {"unassessed"},
            "NA": {"not_applicable"},
            "U": {"unknown", "applicable"},
        }
        if row["applicability"] not in applicable.get(state, {"applicable"}):
            raise ValueError("inconsistent applicability")
        if not row["evidence"] or not row["reason"] or (state == "U" and not row["missing"]):
            raise ValueError("missing evidence, reason or unresolved condition: " + row["rule"])
        for ev in row["evidence"]:
            if not ev["file"] or not ev["reason"] or ev["line"] < 1 or len(ev["sha256"]) != 64:
                raise ValueError("invalid evidence anchor")
        if row["id"] in ids:
            raise ValueError("duplicate check: " + row["rule"])
        ids.add(row["id"])


def stats(rows):
    rows = list(rows)
    states = Counter(r["verdict"] for r in rows if r["applicability"] == "applicable")
    n_i, n_v, n_u = sum(states[t] for t in CLASSES), states["V"], states["U"]
    n_a = n_i + n_v + n_u
    d = n_i + n_v
    counts = Counter(r["applicability"] for r in rows)
    if len(rows) != n_a + counts["unknown"] + counts["not_applicable"] + counts["unassessed"]:
        raise ValueError("candidate accounting mismatch")
    return dict(
        candidates=len(rows),
        N_A=n_a,
        n_I=n_i,
        n_V=n_v,
        n_U=n_u,
        applicability_unknown=counts["unknown"],
        n_NA=counts["not_applicable"],
        n_skipped=counts["unassessed"],
        all_U=n_u + counts["unknown"],
        Cov_A=round(d / n_a, 4) if n_a else None,
        U_A=round(n_u / n_a, 4) if n_a else None,
        P_I=round(n_i / n_a, 4) if n_a else None,
        P_I_given_D=round(n_i / d, 4) if d else None,
    )


def summarize(rows):
    return {name: stats(x for x in rows if x["category"] == name) for name in GROUPS}


def assemble(rows, tree, profile):
    groups = defaultdict(list)
    for row in rows:
        key = [
            tree,
            profile,
            row["skill"],
            row["location"],
            row["action"],
            row["target"],
            row.get("subject"),
        ]
        row["event_id"] = digest(key)[:24]
        row["id"] = digest([key, row["rule"], row["scope"], row["evidence"], row.get("subject")])[
            :24
        ]
        groups[row["event_id"]].append(row)
    rows.sort(
        key=lambda r: (
            r["skill"],
            r["location"]["file"],
            r["location"]["line"],
            r["location"]["column"],
            r["target"],
            r["rule"],
            r["id"],
        )
    )
    validate_events(rows)
    actions, tags = [], Counter()
    for event_id, checks in sorted(groups.items()):
        head = checks[0]
        labels = sorted({x["verdict"] for x in checks if x["verdict"] in CLASSES})
        pending = [
            dict(id=x["id"], category=x["category"], reason=x["reason"], missing=x["missing"])
            for x in checks
            if x["verdict"] == "U"
        ]
        skipped = [x["id"] for x in checks if x["verdict"] == "SKIP"]
        states = {c["verdict"] for c in checks}
        status = (
            "I"
            if labels
            else "U"
            if pending
            else "SKIP"
            if skipped
            else "V"
            if "V" in states
            else "NA"
        )
        tags.update(labels)
        actions.append(
            dict(
                id=event_id,
                skill=head["skill"],
                location=head["location"],
                action=head["action"],
                target=head["target"],
                subject=head.get("subject"),
                status=status,
                labels=labels,
                pending=pending,
                skipped=skipped,
                check_ids=sorted(x["id"] for x in checks),
            )
        )
    active = [x for x in rows if x["verdict"] not in ("NA", "SKIP")]
    omitted = [x for x in rows if x["verdict"] in ("NA", "SKIP")]
    return dict(
        events=active,
        omitted=omitted,
        action_events=actions,
        counts=dict(Counter(r["verdict"] for r in active)),
        gate=dict(Counter(r["gate_reason"] for r in rows)),
        stats=stats(rows),
        by_category=summarize(rows),
        action_stats=dict(
            total=len(actions),
            N_7=sum(bool(a["labels"]) for a in actions),
            labels={c: tags[c] for c in CLASSES},
            states=dict(Counter(a["status"] for a in actions)),
        ),
    )
