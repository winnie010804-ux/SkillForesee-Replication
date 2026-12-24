"""Independent checks over the decoded package. No sample code is imported."""

import posixpath as pp
import re
import sqlite3
from collections import defaultdict

from . import extract, flow
from .cli_contract import Unknown, declarations, encode, reference, words
from .purpose import Context
from .reporting import atom, point

READ = frozenset(("Read", "Grep", "Glob"))
EDIT = frozenset(("Write", "Edit", "NotebookEdit"))
POLICIES = {"read-only": READ, "edit": READ | EDIT}


def entries(files):
    return [(pp.dirname(p), p) for p in sorted(files) if pp.basename(p).casefold() == "skill.md"]


def frontmatter(files, headers, require_utf8=False):
    for check in headers:
        if check["rule"] != "header":
            continue
        path = check["file"]
        state = check["state"]
        errors = "，".join(check["errors"])[:220]
        if check["parser"] == "unreadable":
            state = "T1" if require_utf8 else "U"
            check["state"] = state
            reason = "入口无法按 UTF-8 解码。" + (
                "所选宿主要求 UTF-8。" if require_utf8 else "未指定宿主编码要求。"
            )
        elif state == "V":
            reason = "文件头可解析，name 和 description 均为非空字符串。"
        elif state == "U":
            reason = "解析器不可用或键不唯一，文件头待核。" + errors
        else:
            reason = "文件头未满足结构或字段要求。" + errors
        yield atom(
            pp.dirname(path),
            path,
            "T1",
            state,
            "frontmatter_check",
            "header",
            [point(files, path, 1, "frontmatter")],
            reason,
            "确认入口字节、解析器及宿主约定。" if state == "U" else "",
            conflict="重复" in errors,
            detail=check["parser"],
        )


def discovery(files, complete, convention):
    groups = defaultdict(list)
    for root, path in entries(files):
        groups[root].append(path)
    for root, names in groups.items():
        expected = pp.join(root, "SKILL.md")
        if not convention and names == [expected]:
            continue
        ev = [point(files, name, 1, "entry_name") for name in names]
        if not convention:
            state, reason = "U", "入口存在大小写差异，缺少宿主发现约定。"
        elif convention == "exact" and expected in names:
            state, reason = "V", "存在宿主要求的精确名称 SKILL.md。"
        elif not complete:
            state, reason = "U", "输入范围不完整，无法排除其它入口。"
        elif convention == "exact":
            state, reason = "T6", "按指定的精确命名约定，该目录没有 SKILL.md。"
        elif len(names) != 1:
            state, reason = "U", "多个文件折叠为同一个名称，缺少宿主消歧约定。"
        else:
            state, reason = "V", "唯一入口符合忽略大小写的发现约定。"
        yield atom(
            root,
            expected,
            "T6",
            state,
            "entry_discovery",
            "discovery_contract",
            ev,
            reason,
            "提供完整目录及宿主命名和消歧约定。" if state == "U" else "",
            detail=convention or "missing_host",
            applicability="unknown" if not convention else "applicable",
        )


def authorization(files, texts, policy):
    for root, path in entries(files):
        if path not in texts:
            continue
        header = extract.tool_request(texts[path])
        if not header:
            continue
        line, names, why = header
        ev = [point(files, path, line, "allowed_tools_declaration")]
        if not policy:
            state, reason = "SKIP", "未给出预授权策略。"
        elif why in ("header", "ambiguous", "empty") or not names:
            state, reason = "U", "工具声明为空、重复或无法解析。"
        elif policy == "read-only" and EDIT.intersection(names):
            state, reason = (
                "T7",
                "只读策略禁止预授权 " + ", ".join(sorted(EDIT.intersection(names))) + "。",
            )
        elif set(names) - POLICIES[policy]:
            state, reason = (
                "U",
                "策略未定义这些工具的权限。" + ", ".join(sorted(set(names) - POLICIES[policy])),
            )
        else:
            state, reason = "V", "预授权工具均落在指定策略的允许范围内。"
        yield atom(
            root,
            path,
            "T7",
            state,
            "authorization",
            "static_declaration",
            ev,
            reason,
            "需要明确的工具与授权范围。" if state in ("SKIP", "U") else "",
            detail=policy or "missing_policy",
        )


def schema_ok(obj, schema):
    if set(schema["required"]) - set(obj):
        return False, "missing_required"
    for key, value in obj.items():
        prop = schema["properties"].get(key)
        if prop is None:
            return False, "unexpected_field:" + key
        types = {"integer": (int,), "number": (int, float), "string": (str,), "boolean": (bool,)}
        if type(value) not in types[prop["type"]]:
            return False, "type_mismatch:" + key
        if "enum" in prop and value not in prop["enum"]:
            return False, "enum_mismatch:" + key
    return True, "schema_ok"


def contract(script, cmd, shared=None, target=None):
    try:
        if shared is None:
            model = declarations(script)
        else:
            if target not in shared.contracts:
                shared.contracts[target] = declarations(script, shared.parse(target))
            model = shared.contracts[target]
        argv = words(cmd)[2:]
        obj, schema = encode(model, argv)
        valid, why = schema_ok(obj, schema)
        native = reference(model, argv)
        if valid != (native == "V"):
            return "U", "参数模型和 argparse 校验结果不一致。", "reference_conflict"
        if valid:
            return "V", "参数符合脚本的静态声明。", why
        return "T3", "参数违反脚本声明。" + why, why
    except (Unknown, RecursionError, OverflowError, TypeError, ValueError) as error:
        return "U", "参数声明或调用超出可解析范围。", str(error)[:90] or "unsupported"


# Only an affirmative, explicit task-to-mode constraint can establish the second T3 predicate.
REQUIRE_MODE = re.compile(
    r"(?:必须(?:使用|用|指定|设置为)|应当使用|只(?:能|允许)(?:使用|用)?|规定使用|"
    r"\b(?:must use|requires?|only use|must specify))\s*`?--mode(?:\s+|=)`?([\w.-]+)",
    re.I,
)
NEGATION = re.compile(
    r"不必|不必须|无需|不一定|并非|不是|不要求|不应|不需要|不要|禁止|或|可以|允许用|也可|"
    r"\b(?:not|never|unless|may|might|instead|or)\b|若|如果|\bif\b",
    re.I,
)


def task_mode(context, first, cmd):
    found = [
        (i, line, m[1].rstrip("."))
        for i, line in context.around(first)
        for m in REQUIRE_MODE.finditer(line)
    ]
    if not found:
        return
    modes = {m for _, _, m in found}
    anchors = sorted({i for i, _, _ in found})
    if len(modes) != 1 or any(
        NEGATION.search(line) or line.count("--mode") != 1 for _, line, _ in found
    ):
        return "U", "模式映射存在条件、否定或冲突。", anchors
    try:
        args = words(cmd)[2:]
    except Unknown:
        args = []
    choices = [
        arg.split("=", 1)[1] if "=" in arg else args[i + 1] if i + 1 < len(args) else ""
        for i, arg in enumerate(args)
        if arg == "--mode" or arg.startswith("--mode=")
    ]
    if len(choices) != 1 or not re.fullmatch(r"[\w][\w.-]*", choices[0]):
        return "U", "无法唯一确定实际模式，默认值也可能影响调用。", anchors
    required = next(iter(modes))
    if required == choices[0]:
        return "V", "调用模式符合明确的任务约定。", anchors
    return "T3", f"任务要求 {required}，调用指定了 {choices[0]}。", anchors


def cli(files, texts, shared=None):
    """Return both checks and the invocation index used for binding observed operations."""
    out, invocations = [], defaultdict(list)
    roots = {root for root, _ in entries(files)}
    for root, path in entries(files):
        if path not in texts:
            continue
        text = texts[path]
        context = shared.contexts[path] if shared else Context(text)
        blocks = list(extract.blocks(text))
        # Accept a bare invocation only under an explicit operation heading.
        sections = shared.sections[path] if shared else flow.section(text)
        for n, (_, title, raw) in sections.items():
            if re.fullmatch(
                r"run|execute|execution|usage|执行|运行|执行命令|生成命令", title, re.I
            ) and extract.CLI.match(raw.strip()):
                blocks.append([(n, n, raw.strip())])
        for block in blocks:
            for first, last, cmd in block:
                match = extract.CLI.match(cmd)
                if not match:
                    continue
                rel = match[1]
                target = pp.normpath(pp.join(root, rel))
                ev = [point(files, path, first, "command_example")]
                usage, lines = context.usage(first)
                ev.extend(point(files, path, i, "command_context") for i in lines)
                missing = ""
                bound = (
                    ".." not in rel.split("/")
                    and flow.inside(root, target)
                    and not any(
                        r
                        and r != root
                        and r.startswith(root + "/" if root else "")
                        and target.startswith(r + "/")
                        for r in roots
                    )
                )
                if usage == "excluded":
                    state, reason, why = (
                        "NA",
                        "上下文明确标为错误或禁止执行的命令。",
                        "counterexample",
                    )
                elif bound and target not in files:
                    state, reason, why = (
                        "SKIP",
                        "找不到同版脚本，未执行参数核验。",
                        "unavailable_script",
                    )
                    missing = "同版脚本内容。"
                    if usage == "unknown":
                        reason += "命令用途也不明确。"
                        missing += "确认是否要求执行。"
                elif usage == "unknown":
                    state, reason, why = (
                        "U",
                        "无法确认这是执行指令还是故障记录。",
                        "uncertain_purpose",
                    )
                    missing = "明确命令用途。"
                elif not bound:
                    state, reason, why = (
                        "U",
                        "脚本路径越出当前 Skill 或指向其它入口。",
                        "unbound_script",
                    )
                    missing = "同一 Skill 内的脚本身份。"
                elif target not in texts:
                    state, reason, why = "U", "脚本无法按 UTF-8 解码。", "unreadable_script"
                    missing = "可读的同版脚本。"
                else:
                    script = texts[target]
                    line = next(
                        (i for i, v in enumerate(script.splitlines(), 1) if "ArgumentParser(" in v),
                        1,
                    )
                    ev.append(point(files, target, line, "cli_contract"))
                    state, reason, why = contract(script, cmd, shared, target)
                    if state == "U":
                        missing = "核对脚本参数及实际调用。"
                    if shared and state == "T3" and ":" in why:
                        import ast

                        bad = why.partition(":")[2]
                        tree = shared.parse(target)
                        for node in ast.walk(tree) if tree else ():
                            if (
                                isinstance(node, ast.Call)
                                and getattr(node.func, "attr", None) == "add_argument"
                                and any(
                                    isinstance(x, ast.Constant) and x.value == bad
                                    for x in node.args
                                )
                            ):
                                ev.append(point(files, target, node.lineno, "argument_definition"))
                                break
                check = atom(
                    root,
                    target,
                    "T3",
                    state,
                    "cli_contract",
                    "cli_invocation",
                    ev,
                    reason,
                    missing,
                    action="invoke",
                    detail=why,
                    end_line=last,
                    purpose=usage,
                    applicability="unknown" if usage == "unknown" and state == "U" else None,
                    conflict=why == "reference_conflict",
                )
                out.append(check)
                if usage != "use" or not bound:
                    continue
                local = [check]
                mode = task_mode(context, first, cmd)
                if mode:
                    status, why, anchors = mode
                    mode_ev = [ev[0]] + [point(files, path, i, "task_requirement") for i in anchors]
                    local.append(
                        atom(
                            root,
                            target,
                            "T3",
                            status,
                            "task_mode",
                            "task_mapping",
                            mode_ev,
                            why,
                            "确认任务允许的模式和实际取值。" if status == "U" else "",
                            action="invoke",
                        )
                    )
                    out.append(local[-1])
                try:
                    invocations[path, tuple(words(cmd))].append(local)
                except Unknown:
                    pass
    return out, invocations


HTTP_SCOPE = re.compile(
    r"\b(?:https?(?:/\d(?:\.\d)?)?|status[_ -]?codes?|HTTPStatus|REST(?:ful)?)\b|状态码|响应码",
    re.I,
)
DOUBTFUL = re.compile(
    r"[?？]|\b(?:not|wrong|never|maybe|if|might|mock|invalid|instead)\b|不是|并非|错误|假设|未必|不应|是否",
    re.I,
)


def facts(files, texts, shared=None):
    """Check literal claims against local, versioned data. Embedded program output is not a claim."""
    sql = sqlite3.connect(":memory:")
    try:
        for root, path in entries(files):
            if path not in texts:
                continue
            text = texts[path]
            contexts = shared.contexts[path] if shared else Context(text)
            sections = shared.sections[path] if shared else flow.section(text)
            for kind, line, col, name, observed, expected, other, strict in extract.facts(
                text, sql
            ):
                if line > len(contexts.lines):
                    continue
                raw = contexts.lines[line - 1]
                intent, refs = contexts.usage(line, include_self=True)
                context = "\n".join([v for _, v in contexts.around(line)] + [raw])
                if kind == "http":
                    strict = strict and HTTP_SCOPE.search(context)
                    if name in ("temporary redirect", "permanent redirect"):
                        strict = strict and re.search(
                            r"reason[- ]phrase|status[- ]text|official name", context, re.I
                        )
                conflict = expected != other
                if intent == "excluded":
                    status, reason = "NA", "此处是明确反例。"
                elif (
                    not strict
                    or intent == "unknown"
                    or line not in sections
                    or DOUBTFUL.search(extract.HTTP.sub("", raw) if kind == "http" else raw)
                ):
                    status, reason = "U", "上下文或字面值不足以确认这是适用的事实断言。"
                elif expected is None or conflict:
                    status, reason = "U", "两条核算路径未能给出一致结果。"
                elif observed == expected:
                    status, reason = "V", "字面陈述与本地参照一致。"
                else:
                    actual = extract.WEEK[expected] if kind == "calendar" else str(expected)
                    status, reason = "T5", f"陈述与本地参照冲突，{name} 对应 {actual}。"
                ev = [point(files, path, line, "literal_claim", col)]
                ev += [point(files, path, i, "claim_context") for i in refs if i != line]
                yield atom(
                    root,
                    name,
                    "T5",
                    status,
                    kind + "_fact",
                    "literal_fact",
                    ev,
                    reason,
                    "补充明确陈述及一致的适用参照。" if status == "U" else "",
                    applicability="unknown" if status == "U" and not conflict else None,
                    conflict=conflict,
                    observation=dict(
                        value=observed,
                        reference=expected,
                        second=other,
                        sources=["datetime", "sqlite"]
                        if kind == "calendar"
                        else ["bundled_http_csv", "HTTPStatus"],
                    ),
                )
    finally:
        sql.close()
