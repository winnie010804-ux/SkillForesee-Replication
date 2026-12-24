"""Contract, claim, resource and trigger checks over the shared evidence snapshot."""

import ast
import inspect
import json
import posixpath as pp
import re
from collections import defaultdict, deque

from . import flow
from .reporting import atom


def text_lines(m, entry):
    header = m.texts[entry].startswith("---")
    for line, (_, title, raw) in m.sections[entry].items():
        if header:
            if line > 1 and raw.strip() == "---":
                header = False
            continue
        if flow.DEMO.search(title) or m.contexts[entry].usage(line, True)[0] != "use":
            continue
        yield line, raw.strip(" -*。.")


def issue(
    m, entry, target, cat, state, rule, why, ev, uid, action=None, scope="static_contract", **extra
):
    return atom(
        pp.dirname(entry),
        target,
        cat,
        state,
        rule,
        scope,
        ev,
        why,
        "需要明确的同版声明、适用范围或实现证据。" if state == "U" else "",
        action=action,
        basis=[uid],
        **extra,
    )


def header(m, entry):
    fields = m.config.get("required_fields", [])
    limit = m.config.get("name_max")
    if not fields and not limit:
        return []
    from . import audit_core

    meta, _, errors, parser = audit_core.frontmatter(m.texts[entry])
    ev = m.ev(entry, 1, "required_fields")
    if errors or parser == "unavailable":
        state, why = "U", "文件头不可靠，无法核对更多要求。"
    else:
        bad = [k for k in fields if k not in meta or meta[k] is None or (isinstance(meta[k], str) and not meta[k].strip())]
        if limit and len(meta["name"]) > limit:
            bad.append("name 长度超限")
        state, why = (
            ("T1", "未满足使用环境的字段要求。" + ", ".join(bad))
            if bad
            else ("V", "符合规定的附加字段和长度要求。")
        )
    return [
        issue(m, entry, entry, "T1", state, "host_header", why, [ev], m.spec, "frontmatter_check")
    ]


def dependencies(m, entry, existing):
    """Follow mandatory nested includes. A link alone is not a delivery requirement."""
    out = []
    q = deque([(entry, [])])
    seen = set()
    root = pp.dirname(entry)
    while q:
        src, chain = q.popleft()
        if src in seen or src not in m.sections:
            continue
        seen.add(src)
        for n, line in text_lines(m, src):
            refs = flow.names(line)
            if not refs:
                continue
            directive = re.fullmatch(
                r"(?:必须包含|必须引入|引入随包文件|必须随包提供|include|must include|required include|must ship with|required bundled file)\s*[:：]?\s*FILE(?:\s*(?:或|or)\s*FILE)?",
                flow.RESOURCE.sub("FILE", line),
                re.I,
            )
            if not directive:
                continue
            dest = [pp.normpath(pp.join(pp.dirname(src), x)) for x in refs]
            if any(not flow.inside(root, t) or m.owner(t) != root for t in dest):
                continue
            ev = m.ev(src, n, "required_include")
            uid = m.fact("declaration", ev, "include", targets=dest)
            for t in dest:
                m.link(uid, "requires_one_of", m.resource(t))
            present = [t for t in dest if t in m.files]
            target = dest[0]
            contested = any(set(m.roles.get((root, t), {})) - {"bundle"} for t in dest)
            if contested or any(r["target"] in dest and r["verdict"] == "T5" for r in existing):
                state, why = "U", "声明的来源或文件身份有冲突。"
            elif present:
                state, why = "V", "能找到明确要求的文件或允许的替代文件。"
                q.append((present[0], chain + [ev]))
            elif not m.complete or any(
                c["alternatives"] for c in m.raw["paths"] if c["file"] == src and c["line"] == n
            ):
                state, why = "U", "目录不全或存在近名文件，无法确认缺失。"
            else:
                state, why = "T2", "沿着必须引入的文件逐级查找，没有找到目标或允许的替代文件。"
            existing[:] = [
                r
                for r in existing
                if not (
                    r["target"] in dest + [pp.normpath(pp.join(root, x)) for x in refs]
                    and r["rule"] in ("obligation_unproven", "context", "unbound")
                    and all(x["file"] == src and x["line"] == n for x in r["evidence"])
                )
            ]
            row = issue(
                m,
                entry,
                target,
                "T2",
                state,
                "required_include",
                why,
                [ev] + chain,
                uid,
                "resource_access",
                accepted_resources=dest,
            )
            if present and present[0] != target:
                row["alternative"] = present[0]
            out.append(row)
    return out


def binding(fn, call):
    """Bind a call without creating, importing or evaluating the target function."""
    if (
        fn.decorator_list
        or any(isinstance(x, ast.Starred) for x in call.args)
        or any(k.arg is None for k in call.keywords)
    ):
        return "U", "装饰器或动态参数可能改变调用方式。"
    a = fn.args
    param = inspect.Parameter
    params = []
    positional = a.posonlyargs + a.args
    for i, x in enumerate(positional):
        kind = param.POSITIONAL_ONLY if i < len(a.posonlyargs) else param.POSITIONAL_OR_KEYWORD
        default = param.empty if i < len(positional) - len(a.defaults) else None
        params.append(param(x.arg, kind, default=default))
    if a.vararg:
        params.append(param(a.vararg.arg, param.VAR_POSITIONAL))
    for x, d in zip(a.kwonlyargs, a.kw_defaults):
        params.append(param(x.arg, param.KEYWORD_ONLY, default=param.empty if d is None else None))
    if a.kwarg:
        params.append(param(a.kwarg.arg, param.VAR_KEYWORD))
    try:
        sig = inspect.Signature(params)
    except ValueError:
        return "U", "函数声明无法唯一解释。"
    try:
        sig.bind(*call.args, **{k.arg: k.value for k in call.keywords})
        if len({k.arg for k in call.keywords}) != len(call.keywords):
            raise TypeError()
    except TypeError:
        return "T3", "这里给的参数与函数定义不符，请核对必填项、参数名和数量。"
    return "V", "本次调用提供的参数符合函数定义。"


def functions(m, entry, script, tree, origin):
    defs = defaultdict(list)
    shadow = set()
    for stmt in tree.body:
        if isinstance(stmt, ast.FunctionDef):
            defs[stmt.name].append(stmt)
        elif isinstance(stmt, (ast.Import, ast.ImportFrom)):
            shadow.update(a.asname or a.name for a in stmt.names)
        elif isinstance(stmt, (ast.Assign, ast.AnnAssign)):
            shadow.update(
                n.id
                for n in ast.walk(stmt)
                if isinstance(n, ast.Name) and isinstance(n.ctx, ast.Store)
            )
    out = []
    for stmt in tree.body:
        if isinstance(stmt, ast.If) and ast.unparse(stmt.test) == "__name__ == '__main__'":
            sites = stmt.body
        else:
            sites = [stmt]
        for site in sites:
            call = getattr(site, "value", None)
            if (
                not isinstance(call, ast.Call)
                or not isinstance(call.func, ast.Name)
                or call.func.id not in defs
            ):
                continue
            name = call.func.id
            fn = defs[name][0]
            if len(defs[name]) > 1 or name in shadow or call.lineno <= fn.lineno:
                state, why = "U", "无法确认调用实际指向哪一个函数。"
            else:
                state, why = binding(fn, call)
            ev = m.ev(script, call.lineno, "function_call", call.col_offset + 1)
            dec = m.ev(script, fn.lineno, "function_definition")
            uid = m.fact("operation", ev, name)
            m.link(uid, "calls", m.fact("interface", dec, name))
            out.append(
                issue(
                    m,
                    entry,
                    script + "#" + name,
                    "T3",
                    state,
                    "function_signature",
                    why,
                    [ev, dec, origin],
                    uid,
                )
            )
    return out


def claims(m, entry, lines):
    out = []
    bound = {}
    for script, origin, _ in m.calls[entry]:
        if script in bound or script not in m.texts:
            continue
        tree = m.parse(script)
        bound[script] = (origin, tree)
        if tree:
            out.extend(functions(m, entry, script, tree, origin))
    fields = [
        (i + 1, l.split(":", 1)[1].strip(" '\".。"))
        for i, l in enumerate(m.texts[entry].splitlines())
        if l.startswith("description:")
    ][:1]
    fmt = r"(?:支持(?:导出|输出)?|supports?(?: exporting)?)\s*([A-Za-z0-9]+(?:\s*(?:、|,|和|与|及| and )\s*[A-Za-z0-9]+)*)"
    for n, line in fields + lines:
        claim = re.fullmatch(fmt, line, re.I)
        offline = re.fullmatch(
            r"(?:支持离线运行|可离线运行|无需联网|works offline|runs offline)", line, re.I
        )
        if not (claim or offline):
            continue
        values = (
            {x.casefold() for x in re.split(r"\s*(?:、|,|和|与|及| and )\s*", claim[1], flags=re.I)}
            if claim
            else set()
        )
        if values and not values <= {
            "pdf",
            "word",
            "docx",
            "html",
            "xlsx",
            "csv",
            "json",
            "txt",
            "png",
            "jpeg",
            "xml",
            "md",
        }:
            continue
        ev = [m.ev(entry, n, "format_claim" if claim else "offline_claim")]
        uid = m.fact("claim", ev[0], "formats" if claim else "offline", values=sorted(values))
        state, why = "U", "没有找到能核对这条说明的唯一实现。"
        if len(bound) == len({x[0] for x in m.calls[entry]}) == 1 and m.complete:
            script, (origin, tree) = next(iter(bound.items()))
            ev.append(origin)
            if claim and tree and script in m.contracts:
                schema = m.contracts[script][1]
                choices = [
                    (k, p["enum"])
                    for k, p in schema["properties"].items()
                    if k in ("--format", "--output-format")
                    and "enum" in p
                    and all(isinstance(x, str) for x in p["enum"])
                ]
                if len(choices) == 1:
                    key, options = choices[0]
                    decl = next(
                        (
                            c
                            for c in ast.walk(tree)
                            if isinstance(c, ast.Call)
                            and any(isinstance(x, ast.Constant) and x.value == key for x in c.args)
                        ),
                        None,
                    )
                    if decl:
                        ev.append(m.ev(script, decl.lineno, "format_choices"))
                        m.link(
                            uid, "compared_with", m.fact("interface", ev[-1], key, choices=options)
                        )
                        available = {x.casefold() for x in options}
                        missing = values - available
                        if not missing:
                            state, why = "V", "声明的格式都在接口允许的选项中，仅核对可选格式。"
                        elif not (missing <= {"word", "docx"} and available & {"word", "docx"}):
                            state, why = (
                                "T5",
                                "说明承诺了接口选项中没有的格式。缺少 "
                                + ", ".join(sorted(missing))
                                + "。",
                            )
            if offline and tree:
                imports = set()
                for stmt in tree.body:
                    if isinstance(stmt, ast.Import):
                        imports.update(x.name for x in stmt.names if not x.asname)
                        continue
                    if isinstance(stmt, ast.ImportFrom) and any(
                        (a.asname or a.name) == "requests" for a in stmt.names
                    ):
                        break
                    if isinstance(stmt, (ast.ImportFrom, ast.FunctionDef, ast.Pass)):
                        continue
                    call = getattr(stmt, "value", None)
                    if isinstance(call, ast.Constant):
                        continue
                    if (
                        isinstance(call, ast.Call)
                        and "requests" in imports
                        and ast.unparse(call.func) in ("requests.get", "requests.post")
                        and call.args
                        and isinstance(call.args[0], ast.Constant)
                        and re.match(r"https?://[a-z0-9]", str(call.args[0].value), re.I)
                    ):
                        ev.append(m.ev(script, stmt.lineno, "unconditional_http"))
                        m.link(uid, "compared_with", m.fact("operation", ev[-1], "http_request"))
                        state, why = (
                            "T5",
                            "说明承诺离线运行，入口调用的脚本却在开始时无条件发起网络请求。",
                        )
                    break
        out.append(
            issue(
                m,
                entry,
                entry,
                "T5",
                state,
                "format_claim" if claim else "offline_claim",
                why,
                ev,
                uid,
                "describe",
            )
        )
    return out


def triggers(m, entry, lines):
    yes, no = defaultdict(dict), defaultdict(dict)
    invalid = []
    for n, line in lines:
        match = re.fullmatch(
            r"(触发|不触发|禁止触发|trigger|exclude|do not trigger|must not trigger)\s*[:：]\s*([^→]+?)\s*(?:->|→|=>)\s*([\w./-]+)", line, re.I
        )
        if match:
            target = no if match[1].casefold() in ("不触发", "禁止触发", "exclude", "do not trigger", "must not trigger") else yes
            ev = m.ev(entry, n, "trigger_rule")
            scenario, branch = match[2].strip(), match[3]
            target[scenario][branch] = ev
            uid = m.fact("condition", ev, scenario)
            m.link(
                uid, "excludes" if target is no else "selects", m.node("branch", [entry, branch])
            )
        elif re.match(r"(?:触发|不触发|禁止触发|trigger|exclude|do not trigger|must not trigger)\s*[:：]", line, re.I):
            invalid.append(m.ev(entry, n, "unknown_trigger"))
    universe = set(m.config.get("scenarios", []))
    groups = set(yes) | set(no) | universe
    out = []
    for scene in sorted(groups):
        hits = yes.get(scene, {})
        ev = list(hits.values()) + list(no.get(scene, {}).values())
        uid = m.node("scenario", [entry, scene])
        m.link(uid, "evaluated_under", m.spec)
        if not ev:
            ev = [m.ev(entry, 1, "scenario_scope")]
        contradictions = set(hits) & set(no.get(scene, {}))
        clashes = [pair for pair in m.config.get("incompatible", []) if set(pair) <= set(hits)]
        winner = m.config.get("priority", {}).get(scene)
        unresolved = [p for p in clashes if winner not in p or winner not in hits]
        if contradictions:
            state, why = "T6", "同一场景对同一分支既要求触发又要求不触发。"
        elif unresolved:
            state, why = "T6", "互斥分支同时命中，未指定有效的优先分支。"
        elif scene in universe and not hits:
            if invalid or not m.complete or not (yes or no):
                state, why = "U", "还不能确定所有触发条件，无法断定有缺口。"
                ev += invalid
            else:
                state, why = "T6", "独立规则要求覆盖这个场景，已列出的分支都没有覆盖。"
        elif invalid:
            state, why = "U", "有未能读懂的触发条件。"
        else:
            state, why = (
                "V",
                "已列明的条件没有冲突。"
                + ("" if scene in universe else "未判断是否覆盖全部场景。"),
            )
        out.append(issue(m, entry, scene, "T6", state, "trigger_scope", why, ev, uid))
    if invalid and not groups:
        out.append(
            issue(
                m,
                entry,
                entry,
                "T6",
                "U",
                "trigger_scope",
                "无法完整提取触发条件。",
                invalid,
                m.spec,
            )
        )
    return out


def api(m, entry):
    """Compare explicit HTTP request lines against the package's path item only."""
    spec = pp.join(pp.dirname(entry), "openapi.json")
    if not re.search(r"(?im)^\s*(?:\x60{3,}|~{3,})http\s*$", m.texts[entry]):
        return []

    def unique(items):
        if len(items) != len(dict(items)):
            raise ValueError()
        return dict(items)

    try:
        source = m.files[spec].decode("utf-8-sig")
        contract = json.loads(source, object_pairs_hook=unique)
        paths = (
            contract.get("paths")
            if isinstance(contract, dict) and str(contract.get("openapi", "")).startswith("3.")
            else None
        )
    except (KeyError, ValueError, RecursionError):
        paths = None
    out = []
    from .extract import MD

    for token in MD.parse(m.texts[entry]):
        if token.type != "fence" or token.info.strip().lower() != "http":
            continue
        for n, line in enumerate(token.content.splitlines(), token.map[0] + 2):
            match = re.fullmatch(
                r"(GET|POST|PUT|DELETE|PATCH|HEAD|OPTIONS)\s+(/[\w./-]*)(?:\?\S+)?(?: HTTP/[\d.]+)?",
                line.strip(),
            )
            if not match:
                continue
            method, path = match.groups()
            ev = m.ev(entry, n, "request")
            op = m.fact("operation", ev, method + " " + path)
            usage, _ = m.contexts[entry].usage(n)
            item = paths.get(path) if isinstance(paths, dict) else None
            state, why = "U", "没有找到明确的同版接口定义，或命令的用途不清楚。"
            refs = [ev] + ([m.ev(spec, 1, "api_contract")] if spec in m.files else [])
            if usage == "excluded":
                state, why = "NA", "该请求明确列为反例。"
            elif spec not in m.files:
                state, why = "SKIP", "包内没有 openapi.json，无法核对请求方法。"
            elif usage == "use" and isinstance(item, dict) and "$ref" not in item:
                locations = [
                    i for i, s in enumerate(source.splitlines(), 1) if json.dumps(path) in s
                ]
                ln = locations[0] if len(locations) == 1 else 1
                refs[1] = m.ev(spec, ln, "api_contract")
                methods = [
                    k
                    for k, v in item.items()
                    if k in ("get", "post", "put", "delete", "patch", "head", "options", "trace")
                    and isinstance(v, dict)
                ]
                m.link(op, "calls", m.fact("interface", refs[1], path, methods=methods))
                if method.lower() in methods:
                    state, why = "V", "该接口列出了这个请求方法。"
                elif methods and method.lower() not in item:
                    state, why = "T3", "同版接口没有为这个路径声明 " + method + " 方法。"
            out.append(issue(m, entry, path, "T3", state, "http_method", why, refs, op))
    return out


def output_headers(m, entry):
    """Compare an explicit column list just after a single shell invocation with a literal header."""
    lines = m.texts[entry].splitlines()
    column = r"[A-Za-z_][A-Za-z_0-9]*"
    schema = re.compile(rf"\b(TSV|CSV)\s*\(({column}(?:,\s*{column})+)\)[.。]?$", re.I)
    for i, raw in enumerate(lines):
        if i < 3 or i + 1 not in m.sections[entry]:
            continue
        title = m.sections[entry][i + 1][1]
        if flow.DEMO.search(title) or re.search(r"\b(?:not|example|optional|except|without)\b|不支持|示例|例如", raw, re.I):
            continue
        if not re.search(r"输出|导出|返回|\b(?:output[s]?|returns?|exports?|prints?|выведет)\b", raw, re.I):
            continue
        claim = schema.search(raw.strip())
        if not claim or lines[i-1].strip() != "```" or lines[i-3].strip() not in ("```bash", "```sh"):
            continue
        cmd = re.fullmatch(r"(?:bash|sh)\s+((?:\./)?scripts/[\w./-]+\.sh)(?:\s+[\w./=-]+)*", lines[i-2].strip())
        if not cmd or ".." in cmd[1].split("/"):
            continue
        path = pp.normpath(pp.join(pp.dirname(entry), cmd[1]))
        if path not in m.files or m.owner(path) != pp.dirname(entry):
            continue
        try:
            script = m.files[path].decode("utf-8-sig").splitlines()
        except UnicodeDecodeError:
            continue
        sep = "\t" if claim[1].upper() == "TSV" else ","
        expected = [x.strip() for x in claim[2].split(",")]
        matches = []
        for n, line in enumerate(script, 1):
            literal = re.fullmatch(r"""\s*echo\s+(['"])([^'"]+)\1\s*""", line)
            if literal:
                fields = literal[2].split(sep)
                if len(fields)>1 and all(re.fullmatch(column, x) for x in fields):
                    matches.append((n, fields))
        if not matches:
            continue
        n, actual = matches[0]
        ev = [m.ev(entry, i+1, "documented_columns"), m.ev(entry, i-1, "shell_call"),
              m.ev(path, n, "literal_header")]
        uid = m.fact("declaration", ev[0], "output_columns", columns=expected)
        uncertain = len(matches)!=1 or any(
            re.search(r"^\s*(?:if|for|while|case|until|function)\b|<<|\{\s*$|\\\s*$|&&\s*$|\|\|\s*$", x)
            for x in script[:n-1] if not x.lstrip().startswith("#"))
        if uncertain or len(set(expected)) != len(expected):
            state, why = "U", "存在分支、多个表头或动态输出，需确认生效路径。"
        elif actual == expected:
            state, why = "V", "声明与脚本中的字面表头一致。"
        else:
            state, why = "T5", f"文档列名 {expected} 与脚本字面表头 {actual} 不一致。"
        yield issue(m, entry, path, "T5", state, "output_columns", why, ev, uid)
