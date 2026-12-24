"""One immutable package snapshot, shared indexes and an exportable evidence graph."""

import ast
import posixpath as pp
from collections import defaultdict

from . import flow, path_review, scan
from .purpose import Context
from .reporting import CLASSES, digest, point


def standards(config):
    if config is None:
        config = {}
    allowed = {
        "id",
        "required_fields",
        "name_max",
        "scenarios",
        "incompatible",
        "priority",
        "approval_required",
        "protected_paths",
        "entry_name",
        "utf8",
        "tools",
    }
    if not isinstance(config, dict) or set(config) - allowed:
        raise ValueError("审核规则含有未知字段")
    if config and (not isinstance(config.get("id"), str) or not config["id"].strip()):
        raise ValueError("独立规则需要版本标识 id")
    for field in ["required_fields", "scenarios", "approval_required", "protected_paths"]:
        items = config.get(field, [])
        if not isinstance(items, list) or not all(isinstance(x, str) and x.strip() for x in items):
            raise ValueError(field + " 必须是字符串列表")
    if not set(config.get("approval_required", [])) <= {"send", "upload", "delete", "overwrite"}:
        raise ValueError("未知的受保护动作")
    if config.get("entry_name") not in (None, "exact", "casefold") or config.get("tools") not in (
        None,
        "read-only",
        "edit",
    ):
        raise ValueError("不支持的入口名或工具策略")
    if (
        type(config.get("utf8", False)) != bool
        or type(config.get("name_max", 1)) != int
        or config.get("name_max", 1) < 1
    ):
        raise ValueError("编码或长度规则无效")
    pairs = config.get("incompatible", [])
    if not isinstance(pairs, list) or not all(
        isinstance(x, list)
        and len(x) == 2
        and all(isinstance(k, str) and k.strip() for k in x)
        and x[0] != x[1]
        for x in pairs
    ):
        raise ValueError("incompatible 需列出互斥的分支对")
    ranks = config.get("priority", {})
    if not isinstance(ranks, dict) or not all(
        isinstance(k, str) and isinstance(v, str) for k, v in ranks.items()
    ):
        raise ValueError("priority 应按场景指定优先分支")
    return config


class Model:
    def __init__(self, files, complete, fresh, config):
        self.files = files
        from copy import deepcopy

        self.config = deepcopy(standards(config))
        self.texts, self.unread = scan.documents(files)
        self.raw = path_review.analyze(files, complete, decoded=(self.texts, self.unread))
        self.complete = self.raw["complete"]
        self.fresh = fresh
        self.version = self.raw["tree_digest"]
        self.entries = [p for p in sorted(files) if pp.basename(p).casefold() == "skill.md"]
        self.roots = {pp.dirname(p) for p in self.entries}
        self.contexts = {p: Context(s) for p, s in self.texts.items() if p.lower().endswith(".md")}
        self.sections = {p: flow.section(self.texts[p]) for p in self.contexts}
        self.nodes, self.edges = {}, {}
        self.asts, self.contracts = {}, {}
        self.roles = defaultdict(lambda: defaultdict(list))
        self.calls = defaultdict(list)
        self.covered_plans = set()
        self.fid = {}
        self.spec = self.node(
            "standard", self.config.get("id", "builtin-0.6"), constraints=self.config
        )
        for path in sorted(files):
            self.fid[path] = self.node(
                "file", path, sha256=scan.sha(files[path]), entry=path in self.entries
            )
        for ref in self.raw["paths"]:
            for t in ref["paths"]:
                self.link(
                    self.fid[ref["file"]],
                    "references",
                    self.resource(t),
                    ref["line"],
                    syntax=ref["syntax"],
                    found=t in files,
                )

    def owner(self, p):
        d = pp.dirname(p)
        while d not in self.roots:
            if not d:
                return None
            d = pp.dirname(d)
        return d

    def bind(self, entry, rel):
        root = pp.dirname(entry)
        path = pp.normpath(pp.join(root, rel))
        if flow.inside(root, path) and self.owner(path) == root:
            return path

    def parse(self, path):
        if path not in self.asts:
            try:
                self.asts[path] = ast.parse(self.texts[path])
            except (KeyError, ValueError, SyntaxError, RecursionError, OverflowError):
                self.asts[path] = None
        return self.asts[path]

    def node(self, kind, key, **attrs):
        uid = digest([kind, key])[:24]
        self.nodes.setdefault(uid, dict(id=uid, kind=kind, key=key)).update(attrs)
        return uid

    def link(self, start, relation, end, line=None, **attrs):
        edge = dict(source=start, relation=relation, target=end, line=line, **attrs)
        self.edges[digest(edge)] = edge

    def resource(self, path):
        uid = self.node("resource", path, present=path in self.files)
        if path in self.fid:
            self.link(uid, "resolved_to", self.fid[path])
        return uid

    def ev(self, path, line, role, column=1):
        return point(self.files, path, line, role, column)

    def fact(self, kind, ev, label, **attrs):
        path = ev["file"]
        key = [path, ev["line"], ev.get("column", 1), label]
        uid = self.node(kind, key, source=ev, **attrs)
        self.link(self.fid[path], "contains", uid, ev["line"])
        return uid

    def register_inputs(self, calls):
        for (root, path), roles in self.roles.items():
            for role, evs in roles.items():
                for ev in evs:
                    uid = self.fact("declaration", ev, role + ":" + path, role=role)
                    self.link(uid, "provides", self.resource(path))
        for check in calls:
            if check["rule"] != "cli_contract":
                continue
            ev = check["evidence"][0]
            dst = check["target"]
            uid = self.fact("operation", ev, "invoke", purpose=check["purpose"])
            self.link(uid, "calls", self.resource(dst))
            if dst in self.contracts and check["evidence"][-1]["file"] == dst:
                api = self.fact(
                    "interface", check["evidence"][-1], dst, signature=self.contracts[dst][1]
                )
                self.link(uid, "checked_against", api)
            if check["purpose"] == "use" and check["gate_detail"] != "unbound_script":
                self.calls[ev["file"]].append((dst, ev, uid))

    def attach(self, report):
        counts = defaultdict(int)
        for row in report["events"] + report["omitted"]:
            result = row["verdict"]
            failed = result in CLASSES
            row["status"] = "I" if failed else result
            level = None
            if failed:
                if row["scope"] in ("observed_order", "observed_action", "route_replay"):
                    level = "supplied_observation"
                elif row["scope"] in (
                    "static_declaration",
                    "input_absent",
                    "path_condition",
                    "static_protection",
                ):
                    level = "conditional_risk"
                else:
                    level = "static_failure"
                counts[level] += 1
            row["evidence_level"] = level
            cid = self.node(
                "check", row["id"], category=row["category"], rule=row["rule"], status=row["status"]
            )
            row["evidence_nodes"] = []
            if row["rule"] == "frontmatter_check":
                self.link(cid, "checks", self.fid[row["target"]])
            if row["rule"] == "authorization":
                uid = self.fact("constraint", row["evidence"][0], "allowed-tools")
                self.link(cid, "uses", uid)
            self.link(cid, "evaluated_under", self.spec)
            for ev in row["evidence"]:
                anchor = self.fact("source", ev, ev["reason"])
                self.link(cid, "supported_by", anchor)
                row["evidence_nodes"].append(anchor)
            for uid in row.get("basis", []):
                self.link(cid, "uses", uid)
            for e in row["evidence"]:
                if e["reason"] in (
                    "read",
                    "write",
                    "pathlib_read",
                    "user",
                    "generated",
                    "inventory",
                    "bundle",
                ):
                    ref = self.fact(
                        "operation"
                        if e["reason"] in ("read", "write", "pathlib_read")
                        else "declaration",
                        e,
                        e["reason"] + ":" + row["target"],
                    )
                    self.link(
                        ref,
                        {"read": "reads", "pathlib_read": "reads", "write": "generates"}.get(
                            e["reason"], "provides"
                        ),
                        self.resource(row["target"]),
                    )
                    self.link(cid, "uses", ref)
            if row["action"] == "resource_access":
                self.link(cid, "checks", self.resource(row["target"]))
            if row["alternative"]:
                self.link(
                    self.resource(row["target"]), "alternative", self.resource(row["alternative"])
                )
        index = {r["id"]: r for r in report["events"] + report["omitted"]}
        for event in report["action_events"]:
            event["evidence_levels"] = sorted(
                {
                    index[i]["evidence_level"]
                    for i in event["check_ids"]
                    if index[i]["evidence_level"]
                }
            )
        report["issue_counts"] = {
            k: counts[k]
            for k in (
                "static_failure",
                "conditional_risk",
                "controlled_execution",
                "supplied_observation",
            )
        }
        if any(
            edge["source"] not in self.nodes or edge["target"] not in self.nodes
            for edge in self.edges.values()
        ):
            raise ValueError("unresolved graph edge")
        report["evidence_model"] = dict(
            schema="0.6",
            version=self.version,
            nodes=sorted(self.nodes.values(), key=lambda x: x["id"]),
            edges=[self.edges[k] for k in sorted(self.edges)],
        )
        report["coverage"] = {}
        for cat in CLASSES:
            states = {r["status"] for r in index.values() if r["category"] == cat}
            report["coverage"][cat] = [k for k in ("I", "V", "U", "NA", "SKIP") if k in states] or [
                "NO_CANDIDATE"
            ]
