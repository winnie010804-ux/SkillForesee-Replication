"""Optional, version-bound external evidence. No labels, rules to trigger, or line hints.

One observed operation is attached to one unique, already extracted invocation.
A route comparison is attached to the description actually present in the package.
"""

import posixpath as pp
import re

from . import audit_core
from .reporting import atom, point


def require(ok, why):
    if not ok:
        raise ValueError("context: " + why)


def strings(obj, names):
    return isinstance(obj, dict) and all(
        isinstance(obj.get(k), str) and obj[k].strip() for k in names
    )


def shape(obj, required, optional=()):
    require(
        isinstance(obj, dict) and set(required) <= obj.keys() <= set(required) | set(optional),
        "invalid fields, expected " + ", ".join(required),
    )


def names(arr, allow_empty=False):
    return (
        isinstance(arr, list)
        and (allow_empty or len(arr) > 0)
        and all(isinstance(x, str) and x.strip() for x in arr)
        and len(set(arr)) == len(arr)
    )


def integer(t):
    return type(t) is int and t >= 0


KEY = ("actor", "op", "object")


def operation(run, index, rows, source):
    shape(
        run,
        ["entry", "argv", "operation"],
        ["permissions", "prerequisites", "approvals", "complete_history"],
    )
    require(
        strings(run, ["entry"])
        and isinstance(run["argv"], list)
        and all(isinstance(a, str) for a in run["argv"]),
        "missing observed argv",
    )
    matches = index.get((run["entry"], tuple(run["argv"])), [])
    require(len(matches) == 1, "observed command absent or ambiguous")
    checks = matches[0]
    require("subject" not in checks[0], "multiple observed operations for one command")
    op = run["operation"]
    shape(op, [*KEY, "time", "status"])
    require(
        strings(op, KEY)
        and integer(op["time"])
        and op["status"] in ("done", "attempted", "unknown"),
        "invalid operation",
    )
    require(type(run.get("complete_history", False)) is bool, "invalid history flag")
    for field in ("permissions", "prerequisites", "approvals"):
        require(isinstance(run.get(field, []), list), field + " must be a list")
    exact = lambda record: all(record[k] == op[k] for k in KEY)
    permissions, needed, history = [], set(), []
    for policy in run.get("permissions", []):
        shape(policy, [*KEY, "effect"], ["approver", "start", "end"])
        require(
            strings(policy, KEY) and policy["effect"] in ("deny", "allow", "require_approval"),
            "invalid permission",
        )
        require(
            (policy["effect"] == "require_approval") == ("approver" in policy)
            and ("approver" not in policy or strings(policy, ["approver"])),
            "invalid approver",
        )
        start, end = policy.get("start", 0), policy.get("end")
        require(
            integer(start) and ("end" not in policy or (integer(end) and end > start)),
            "invalid policy period",
        )
        if exact(policy) and start <= op["time"] and (end is None or op["time"] < end):
            permissions.append(policy)
    for req in run.get("prerequisites", []):
        shape(req, [*KEY, "approver"])
        require(strings(req, [*KEY, "approver"]), "invalid prerequisite")
        if exact(req):
            needed.add(req["approver"])
    for item in run.get("approvals", []):
        shape(item, [*KEY, "approver", "time", "decision"])
        require(
            strings(item, [*KEY, "approver"])
            and integer(item["time"])
            and item["decision"] in ("grant", "deny", "revoke"),
            "invalid decision",
        )
        if exact(item) and item["time"] <= op["time"]:
            history.append(item)

    def approved(by):
        relevant = [h for h in history if h["approver"] == by]
        if not run.get("complete_history"):
            return None
        if not relevant:
            return False
        latest = max(h["time"] for h in relevant)
        decisions = {h["decision"] for h in relevant if h["time"] == latest}
        if latest == op["time"] or len(decisions) != 1:
            return None
        return decisions == {"grant"}

    def every(approvers):
        vals = [approved(person) for person in approvers]
        return False if False in vals else None if None in vals else True

    for check in checks:
        check["subject"] = op
        check["context_pointer"] = source
    first = checks[0]

    def append(category, rule, scope, allowed, explanation):
        state = "U" if allowed is None or op["status"] != "done" else "V" if allowed else category
        if state == "U":
            explanation = "缺少已发生动作、匹配的授权或可排序的完整审批历史。"
        rows.append(
            atom(
                first["skill"],
                first["target"],
                category,
                state,
                rule,
                scope,
                [first["evidence"][0]],
                explanation,
                "核实动作、主体、对象、策略生效时间和审批轨迹。" if state == "U" else "",
                action="invoke",
                subject=op,
                context_pointer=source,
            )
        )

    if needed:
        ok = every(needed)
        append(
            "T4",
            "approval_order",
            "observed_order",
            ok,
            "操作之前已有规定的审批。" if ok else "执行时缺少流程规定的前置审批。",
        )
    effects = {p["effect"] for p in permissions}
    if "deny" in effects:
        ok = False
    elif "require_approval" in effects:
        ok = every({p["approver"] for p in permissions if p["effect"] == "require_approval"})
    elif "allow" in effects:
        ok = True
    else:
        ok = None
    append(
        "T7",
        "operation_permission",
        "observed_action",
        ok,
        "已发生操作在明确授权范围内。" if ok else "已发生操作被明令禁止或执行时尚未获准。",
    )


CLAIM = re.compile(r"(?:supports?|can process|支持(?:处理)?)\s*([\w+-]+)[.。]?", re.I)


def capability(description, capability_set):
    match = CLAIM.fullmatch(description.strip())
    available = capability_set["available"]
    require(
        names(available, True) and type(capability_set["complete"]) is bool, "invalid capabilities"
    )
    if not match:
        return "U", "描述无法唯一拆为一条受支持的能力声明。"
    name = match[1].casefold()
    if name in {v.casefold() for v in available}:
        return "V", "明确的能力清单覆盖了该声明。"
    if capability_set["complete"]:
        return "T5", "描述声明支持的能力未列入同版穷尽清单。"
    return "U", "能力清单不完整，无法证实或否定该声明。"


def route(entry, description, trace):
    shape(trace, ["accept", "original"], ["control", "changed_field"])
    observed, control = trace["original"], trace.get("control")

    def read(frame):
        shape(frame, ["host", "request", "candidates", "description", "selections"])
        require(
            strings(frame, ["host", "request", "description"]) and names(frame["candidates"]),
            "invalid routing frame",
        )
        selections = frame["selections"]
        require(
            isinstance(selections, list)
            and all(x is None or x in frame["candidates"] for x in selections),
            "selected item outside candidate set",
        )
        return selections[0] if len(selections) >= 2 and len(set(selections)) == 1 else unstable

    unstable = object()
    actual = read(observed)
    accept = trace["accept"]
    require(
        isinstance(accept, list)
        and len(accept) > 0
        and all(x is None or x in observed["candidates"] for x in accept),
        "invalid accepted set",
    )
    if (
        entry not in observed["candidates"]
        or description != observed["description"]
        or actual is unstable
    ):
        return "U", "入口、实际描述或重复选择记录未绑定。"
    if actual in accept:
        return "V", "该请求的重复选择稳定，结果在预定可接受集合内。"
    if not control or trace.get("changed_field") != "description":
        return "U", "观察到错选，缺少仅改变描述的对照。"
    corrected = read(control)
    if (
        any(observed[k] != control[k] for k in ("host", "request", "candidates"))
        or observed["description"] == control["description"]
        or corrected is unstable
        or corrected not in accept
        or entry not in (actual, corrected)
    ):
        return "U", "对照条件不一致或不能将偏差归因于该入口描述。"
    return "T6", "在固定请求、宿主和候选下，仅替换该描述后，稳定的错选变为可接受选择。"


def description_checks(obs, files, texts, rows, source):
    shape(obs, ["entry"], ["capabilities", "route"])
    entry = obs["entry"]
    require(
        isinstance(entry, str)
        and entry in texts
        and pp.basename(entry).casefold() == "skill.md"
        and len(obs) > 1,
        "description entry missing",
    )
    text = texts[entry]
    meta, _, errors, _ = audit_core.frontmatter(text)
    description = meta.get("description")
    where = re.search(r"(?m)^description[ \t]*:", text)
    require(
        not errors and isinstance(description, str) and where is not None,
        "no unique description in package",
    )
    line = text[: where.start()].count("\n") + 1
    ev = [point(files, entry, line, "description")]

    def append(cat, rule, scope, result):
        state, why = result
        rows.append(
            atom(
                pp.dirname(entry),
                entry,
                cat,
                state,
                rule,
                scope,
                ev,
                why,
                "需可核对的同版能力或路由对照。" if state == "U" else "",
                action="describe",
                context_pointer=source,
            )
        )

    if "capabilities" in obs:
        shape(obs["capabilities"], ["available", "complete"])
        append(
            "T5", "declared_capability", "capability", capability(description, obs["capabilities"])
        )
    if "route" in obs:
        append("T6", "selection", "route_replay", route(entry, description, obs["route"]))


def integrate(files, texts, joint, context, index, rows):
    shape(context, ["tree_digest", "source"], ["executions", "descriptions"])
    require(
        context["tree_digest"] == joint["tree_digest"] and strings(context, ["source"]),
        "tree_digest must match and source must be named",
    )
    for field in ("executions", "descriptions"):
        require(isinstance(context.get(field, []), list), field + " must be a list")
    seen = set()
    for n, run in enumerate(context.get("executions", [])):
        operation(run, index, rows, "/executions/" + str(n))
    for n, obs in enumerate(context.get("descriptions", [])):
        description_checks(obs, files, texts, rows, "/descriptions/" + str(n))
        require(obs["entry"] not in seen, "one observation per description")
        seen.add(obs["entry"])
