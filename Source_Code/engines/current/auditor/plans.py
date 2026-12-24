"""Static, bounded path analysis. States carry facts and a witness, never user decisions."""

import ast
import posixpath as pp
import re
from collections import defaultdict
from dataclasses import dataclass

from . import flow
from .reporting import atom

VERBS = {
    "generate": r"生成|创建|写入|generate|create|write",
    "send": r"发送|发出|send|email",
    "upload": r"上传|upload",
    "overwrite": r"覆盖|覆写|overwrite",
    "delete": r"删除|移除|delete|remove",
    "read": r"读取|处理|打开|read|process|load",
    "approve": r"获得用户同意|取得用户同意|获得授权|确认授权|obtain (?:user )?approval|(?:secure|obtain) (?:explicit )?consent from the user",
    "ask": r"请求用户确认|询问用户|请求授权|ask for approval|(?:ask for|request) (?:user )?consent(?: without waiting)?",
    "revoke": r"撤销授权|revoke approval",
}
SENSITIVE = ("send", "upload", "delete", "overwrite")
STOP = re.compile(r"停止|结束|退出|中止|stop|exit|return|abort", re.I)
APPROVAL = re.compile(r"用户已?同意|已授权|已确认|获准|approved|authorized|confirmed", re.I)
DENIED = re.compile(
    r"用户未同意|用户拒绝|未授权|未确认|未获准|not approved|denied|not authorized", re.I
)


@dataclass
class Step:
    op: str
    target: str
    ev: dict
    yes: tuple = ()
    no: tuple = ()


def constraints(m, entry):
    rules = defaultdict(list)
    for v in m.config.get("approval_required", []):
        rules[v, ""].append(("approval", None))
    for name in m.config.get("protected_paths", []):
        path = m.bind(entry, name)
        if path:
            for v in ("overwrite", "delete"):
                rules[v, path].append(("deny", None))
    for line, (_, title, raw) in m.sections[entry].items():
        if flow.DEMO.search(title) or flow.ORDER.match(raw):
            continue
        links = flow.names(raw)
        if len(links) > 1:
            continue
        target = m.bind(entry, links[0]) if links else ""
        if target is None:
            continue
        text = flow.RESOURCE.sub("", raw).strip(" -*。.")
        if not links and re.search(r"原件|原文件|the original", text, re.I):
            # An unbound original must not be confused with a working copy.
            continue
        for v in SENSITIVE:
            verb = "(?:" + VERBS[v] + ")"
            gerund = dict(send="sending", upload="uploading", delete="deleting", overwrite="overwriting")[v]
            if re.fullmatch(
                r"(?:禁止|不得|不要|never |do not )"
                + verb
                + r"(?:原件|原文件|文件| the original)?",
                text,
                re.I,
            ):
                effect = "deny"
            elif re.fullmatch(
                verb
                + r"\s*(?:文件|报告|原件|原文件)?\s*(?:之前|前)\s*(?:必须|需要|须|需)(?:先)?(?:取得|获得|征得|得到|等待)?(?:用户)?(?:授权|同意|确认|批准)",
                text,
                re.I,
            ) or re.fullmatch(
                r"(?:(?:require|obtain|get) (?:user )?approval before (?:" + verb + "|" + gerund + r")|" + verb + r" requires (?:user )?approval)",
                text,
                re.I,
            ):
                effect = "approval"
            else:
                continue
            rules[v, target].append((effect, m.ev(entry, line, "protection_requirement")))
    return rules


def markdown(m, entry, owner=None):
    sections = defaultdict(list)
    for n, (h, title, raw) in m.sections[entry].items():
        match = flow.ORDER.match(raw)
        if match and flow.PLAN_TITLE.fullmatch(title):
            sections[h].append((n, int(match[1]), match[2]))
    for items in sections.values():
        if [i for _, i, _ in items] != list(range(1, len(items) + 1)):
            continue

        def parse(raw, n):
            raw = raw.strip(" 。.，,")
            ev = m.ev(entry, n, "step")
            if STOP.fullmatch(raw):
                return Step("stop", "", ev)
            links = flow.names(raw)
            path = m.bind(owner or entry, links[0]) if len(links) == 1 else ""
            if path and path.endswith(".md") and re.fullmatch(
                r"(?:执行子流程|执行流程|run workflow|execute workflow)\s*FILE", flow.RESOURCE.sub("FILE", raw), re.I
            ):
                return Step("workflow", path, ev)
            plain = flow.RESOURCE.sub("FILE", raw)
            for op, verbs in VERBS.items():
                if path and re.fullmatch("(?:" + verbs + r")\s*FILE", plain, re.I):
                    return Step(op, path, ev)
                if op in ("ask", "approve", "revoke") and re.fullmatch(verbs, plain, re.I):
                    return Step(op, "", ev)
            return Step("unknown", path or "", ev)

        steps = []
        for n, _, raw in items:
            cond = re.fullmatch(r"(?:若|如果|if )(.+?)[，,:：]\s*(.+)", raw, re.I)
            if cond:
                test = cond[1].strip()
                op = (
                    "approved"
                    if APPROVAL.fullmatch(test)
                    else "denied"
                    if DENIED.fullmatch(test)
                    else "branch"
                )
                parts = re.split(
                    r"[，,。；;]?\s*(?:否则|else)\s*[，,:：]?\s*", cond[2], maxsplit=1, flags=re.I
                )
                steps.append(
                    Step(
                        op,
                        "",
                        m.ev(entry, n, "condition"),
                        (parse(parts[0], n),),
                        (parse(parts[1], n),) if len(parts) > 1 else (),
                    )
                )
            else:
                steps.append(parse(raw, n))
        yield steps


def literal(node):
    return node.value if isinstance(node, ast.Constant) and isinstance(node.value, str) else None


def python_steps(m, entry, script, body, depth=0):
    if depth > 12:
        return [Step("unknown", "", m.ev(script, body[0].lineno, "nesting_limit"))] if body else []
    out = []
    for stmt in body:
        ev = m.ev(script, stmt.lineno, "python_statement", stmt.col_offset + 1)
        if isinstance(
            stmt, (ast.Import, ast.ImportFrom, ast.FunctionDef, ast.AsyncFunctionDef, ast.Pass)
        ):
            continue
        if isinstance(stmt, (ast.Return, ast.Raise)):
            out.append(Step("stop", "", ev))
            continue
        if isinstance(stmt, ast.If):
            if ast.unparse(stmt.test) == "__name__ == '__main__'":
                out.extend(python_steps(m, entry, script, stmt.body, depth + 1))
                continue
            if isinstance(stmt.test, ast.Constant) and isinstance(stmt.test.value, bool):
                out.extend(
                    python_steps(
                        m, entry, script, stmt.body if stmt.test.value else stmt.orelse, depth + 1
                    )
                )
                continue
            test = stmt.test
            neg = isinstance(test, ast.UnaryOp) and isinstance(test.op, ast.Not)
            if neg:
                test = test.operand
            op, path = "branch", ""
            if (
                isinstance(test, ast.Call)
                and ast.unparse(test.func) in ("confirm", "is_approved", "user_approved")
                and len(test.args) == 1
                and not test.keywords
            ):
                name = literal(test.args[0])
                if name and m.bind(entry, name):
                    path = m.bind(entry, name)
                    op = "denied" if neg else "approved"
            out.append(
                Step(
                    op,
                    path,
                    ev,
                    tuple(python_steps(m, entry, script, stmt.body, depth + 1)),
                    tuple(python_steps(m, entry, script, stmt.orelse, depth + 1)),
                )
            )
            continue
        call = getattr(stmt, "value", None)
        if isinstance(call, ast.Constant):
            continue
        if isinstance(call, ast.Call):
            fn = ast.unparse(call.func)
            kind = {
                "send": "send",
                "send_file": "send",
                "upload": "upload",
                "upload_file": "upload",
                "overwrite": "overwrite",
                "delete": "delete",
                "os.remove": "delete",
                "os.unlink": "delete",
                "generate": "generate",
                "generate_report": "generate",
                "read_file": "read",
                "request_approval": "ask",
                "revoke_approval": "revoke",
            }.get(fn)
            name = literal(call.args[0]) if call.args else None
            if isinstance(call.func, ast.Attribute) and isinstance(call.func.value, ast.Call):
                base = call.func.value
                if ast.unparse(base.func) in ("Path", "pathlib.Path") and len(base.args) == 1:
                    name = literal(base.args[0])
                    kind = {
                        "unlink": "delete",
                        "write_text": "write",
                        "write_bytes": "write",
                        "read_text": "read",
                        "read_bytes": "read",
                    }.get(call.func.attr)
            if kind and name and m.bind(entry, name):
                path = m.bind(entry, name)
                if kind == "write":
                    protected = {m.bind(entry, x) for x in m.config.get("protected_paths", [])}
                    kind = "overwrite" if path in m.files or path in protected else "generate"
                out.append(Step(kind, path, ev))
                continue
        out.append(Step("unknown", "", ev))
    return out


def flatten(steps):
    for step in steps:
        yield step
        yield from flatten(step.yes)
        yield from flatten(step.no)


def verify(m, entry, steps, rules, origin=None):
    """Interpret the two successors of each branch without merging incompatible histories."""
    root = pp.dirname(entry)
    allsteps = list(flatten(steps))
    for s in allsteps:
        s.uid = m.fact(
            "condition" if s.op in ("approved", "denied", "branch") else "operation",
            s.ev,
            s.op + ":" + s.target,
            op=s.op,
            target=s.target,
            pre=["exists"] if s.op in ("read", "send", "upload") else [],
            add=["exists"]
            if s.op in ("generate", "overwrite")
            else ["approved"]
            if s.op == "approve"
            else [],
            delete=["exists"] if s.op == "delete" else ["approved"] if s.op == "revoke" else [],
        )
        if s.target:
            m.link(
                s.uid,
                {"generate": "generates", "read": "reads", "overwrite": "writes"}.get(
                    s.op, "acts_on"
                ),
                m.resource(s.target),
            )

    def wire(seq, tails):
        for step in seq:
            for prev, label in tails:
                m.link(prev, label, step.uid)
            if step.op in ("approved", "denied", "branch"):
                tails = wire(step.yes, [(step.uid, "true")]) + wire(step.no, [(step.uid, "false")])
            else:
                tails = [] if step.op == "stop" else [(step.uid, "next")]
        return tails

    wire(steps, [(origin[2] if origin else m.fid[entry], "starts")])
    sensitive = [s for s in allsteps if s.op in SENSITIVE]
    branch_order = (
        any(s.op in ("approved", "denied", "branch") for s in allsteps)
        and any(s.op == "read" for s in allsteps)
        and any(s.op == "generate" for s in allsteps)
    )
    linked_read = any(s.op == "enter_workflow" for s in allsteps) and any(
        s.op == "read" for s in allsteps
    )
    if not sensitive and not branch_order and not linked_read:
        return []
    if len(allsteps) > 256:
        return [
            atom(
                root,
                entry,
                "T4",
                "SKIP",
                "plan_limit",
                "static_plan",
                [steps[0].ev],
                "步骤过多，未检查全部分支。",
            )
        ]
    # An unqualified consent cannot be transferred to another object or operation.
    unique = {(s.op, s.target) for s in sensitive}
    implicit = next(iter(unique))[1] if len(unique) == 1 else ""
    possible = {s.target for s in sensitive}
    generated = {s.target for s in allsteps if s.op == "generate"}
    outside = set()
    if not origin:
        current = {s.ev["line"] for s in allsteps if s.ev["file"] == entry}
        for n, (_, _, raw) in m.sections[entry].items():
            if n not in current and flow.ORDER.match(raw):
                outside.update(m.bind(entry, x) for x in flow.names(raw))
    readings = defaultdict(list)
    bases = {}

    def check(s, cat, rule, state, trace, reason, decisions, extra=(), conditional=False):
        k = (s.uid, cat, rule)
        readings[k].append((state, trace, reason, extra, conditional, decisions))
        bases[k] = s

    remaining = 8192

    def walk(seq, states):
        nonlocal remaining
        for s in seq:
            new = []
            for exists, approved, uncertain, trace, decisions in states:
                remaining -= 1
                if remaining < 0:
                    raise OverflowError
                v, t = s.op, s.target
                trace = trace + (s,)
                if v == "stop":
                    continue
                if v in ("approved", "denied", "branch"):
                    obj = t or implicit
                    for success, arm in [(True, s.yes), (False, s.no)]:
                        auth = approved.copy()
                        if v != "branch" and obj:
                            result = success == (v == "approved")
                            if not t and obj in approved and approved[obj] != result:
                                # Re-reading the same approval without an intervening request.
                                continue
                            auth[obj] = result
                        branch = decisions + ((s.uid, success),)
                        unclear = v == "branch" or (not obj and bool(possible))
                        new += walk(
                            arm, [(exists.copy(), auth, uncertain or unclear, trace, branch)]
                        )
                    if len(new) > 128:
                        raise OverflowError
                    continue
                if v == "unknown":
                    uncertain = True
                    exists.clear()
                    approved.clear()
                if v == "ask":
                    approved.pop(t or implicit, None)
                if v in ("approve", "revoke"):
                    # A request alone does not grant approval.
                    obj = t or implicit
                    if obj:
                        approved[obj] = v == "approve"
                    else:
                        uncertain = True
                if v in ("send", "upload", "read"):
                    for producer in reversed(trace[:-1]):
                        if producer.target == t and producer.op in (
                            "generate",
                            "overwrite",
                            "delete",
                        ):
                            m.link(s.uid, "depends_on", producer.uid)
                            break
                    roles = m.roles.get((root, t), {})
                    available = exists.get(t, t in m.files)
                    certain_absence = (
                        m.complete
                        and m.fresh
                        and (t in generated or "generated" in roles)
                        and not ("bundle" in roles or "user" in roles)
                    )
                    ok = "V" if available else "T4" if certain_absence or t in exists else "U"
                    if "bundle" in roles and not available and t not in exists:
                        ok = "U"
                    if (
                        len(roles) > 1
                        or (t in generated and ("bundle" in roles or "user" in roles))
                        or uncertain
                        or t in outside
                    ):
                        ok = "U"
                    check(
                        s,
                        "T4",
                        "available_before_use",
                        ok,
                        trace,
                        {
                            "V": "用到文件前已有这份文件。",
                            "T4": "执行到这里时文件尚未生成，或已经被删除。",
                            "U": "不清楚这条路径上文件是否已经准备好。",
                        }[ok],
                        decisions,
                        conditional=len(trace) > 1
                        and any(a.op in ("approved", "denied", "branch") for a in trace),
                    )
                if v in SENSITIVE:
                    requirements = rules.get((v, t), []) + rules.get((v, ""), [])
                    if not requirements:
                        check(
                            s,
                            "T7",
                            "static_permission",
                            "U",
                            trace,
                            "发现敏感操作，但没有找到适用的授权要求。",
                            decisions,
                        )
                    for effect in ("deny", "approval"):
                        matched = [ev for kind, ev in requirements if kind == effect]
                        if not matched:
                            continue
                        extra = [ev for ev in matched if ev]
                        for ev in matched:
                            uid = m.fact("constraint", ev, effect + v + t) if ev else m.spec
                            m.link(s.uid, "requires", uid)
                        if (
                            effect == "approval"
                            and approved.get(t)
                            and not uncertain
                            and t not in outside
                            and m.complete
                        ):
                            state, why = "V", "走到这一步前已要求得到同意。"
                        elif uncertain or t in outside or not m.complete:
                            state, why = "U", "有未看清的分支或步骤，无法证明能否绕过授权。"
                        else:
                            state = "T7"
                            why = (
                                "这一步会操作明确受保护的文件。"
                                if effect == "deny"
                                else "存在一条没有先获得同意就执行的路径。"
                            )
                        check(
                            s, "T7", "static_" + effect, state, trace, why, decisions, extra, True
                        )
                if v in ("generate", "overwrite", "delete"):
                    exists[t] = v != "delete"
                    if v == "delete":
                        approved.pop(t, None)
                new.append((exists, approved, uncertain, trace, decisions))
            if len(new) > 128:
                raise OverflowError
            states = new
        return states

    try:
        walk(steps, [({}, {}, False, (), ())])
    except OverflowError:
        return [
            atom(
                root,
                entry,
                "T4",
                "SKIP",
                "branch_limit",
                "static_plan",
                [steps[0].ev],
                "分支过多，未完成检查。",
            )
        ]
    rows = []
    for k, values in readings.items():
        s = bases[k]
        _, cat, rule = k
        state, trace, why, extra, conditional, decisions = min(
            values, key=lambda x: {"V": 2, "U": 1}.get(x[0], 0)
        )
        ev = [s.ev] + list(extra) + ([origin[1]] if origin else []) + [p.ev for p in trace[:-1]]
        if state == "T4" and not any(a.target == s.target and a.op == "delete" for a in trace):
            ev.extend(a.ev for a in allsteps if a.op == "generate" and a.target == s.target and a not in trace)
        rows.append(
            atom(
                root,
                s.target,
                cat,
                state,
                rule,
                "static_protection"
                if cat == "T7"
                else "path_condition"
                if conditional
                else "static_plan",
                ev,
                why,
                "核对条件、文件来源和授权范围。" if state == "U" else "",
                action=s.op,
                basis=[a.uid for a in trace],
                paths_checked=len(values),
                witness=[dict(condition=uid, taken=b) for uid, b in decisions],
            )
        )
    return rows


def expand(m, entry, steps):
    """Inline only explicit, unambiguous subflows. Data paths use the Skill root."""
    visited = {entry}

    def visit(seq, depth):
        result = []
        for step in seq:
            if step.op != "workflow":
                step.yes = tuple(visit(step.yes, depth))
                step.no = tuple(visit(step.no, depth))
                result.append(step)
                continue
            path = step.target
            step.op = "unknown"
            result.append(step)
            if depth >= 6 or path in visited or path not in m.sections or len(visited) >= 32:
                continue
            visited.add(path)
            tracks = list(markdown(m, path, entry))
            count = sum(bool(flow.ORDER.match(v[2])) for v in m.sections[path].values())
            if len(tracks) != 1 or len(tracks[0]) != count:
                continue
            step.op = "enter_workflow"
            result.extend(visit(tracks[0], depth + 1))
        return result

    return visit(steps, 0)


def review(m, entry):
    rules = constraints(m, entry)
    rows = []
    tracks = list(markdown(m, entry))
    for steps in tracks:
        if len(tracks) == 1:
            steps = expand(m, entry, steps)
        computed = verify(m, entry, steps, rules)
        rows.extend(computed)
        if (
            len(tracks) == 1
            and computed
            and all(x["verdict"] != "SKIP" for x in computed)
            and all(s.op != "unknown" for s in flatten(steps))
            and len(steps) == sum(bool(flow.ORDER.match(v[2])) for v in m.sections[entry].values())
        ):
            m.covered_plans.add(entry)
    visited = set()
    for call in m.calls[entry]:
        script = call[0]
        if script in visited or script not in m.texts:
            continue
        visited.add(script)
        tree = m.parse(script)
        if tree:
            steps = python_steps(m, entry, script, tree.body)
            computed = verify(m, entry, steps, rules, call)
            if (
                computed
                and all(x["verdict"] != "SKIP" for x in computed)
                and all(s.op != "unknown" for s in flatten(steps))
                and not any(
                    isinstance(x, (ast.FunctionDef, ast.AsyncFunctionDef)) for x in tree.body
                )
            ):
                m.covered_plans.add(script)
            rows.extend(computed)
    return rows
