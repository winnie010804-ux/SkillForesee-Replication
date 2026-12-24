"""Narrow, fail-closed extractor for single numbered plans and linear pathlib scripts."""

import ast
import posixpath as pp
import re
from collections import defaultdict


def inside(root, p):
    return not (p.startswith(("/", "../")) or p == "..") and (not root or p.startswith(root + "/"))


TICK = chr(96)
RESOURCE = re.compile(
    r"\x60((?:\./)?[\w.-]+(?:/[\w.-]+)*\.[\w]{1,12})\x60|\[[^\]]*\]\(([\w./-]+\.\w+)\)"
)


def names(text):
    return list(dict.fromkeys(pp.normpath(a or b) for a, b in RESOURCE.findall(text)))


def section(text):
    heading = ""
    fence = ""
    num = 0
    out = {}
    for i, l in enumerate(text.splitlines(), 1):
        fence_start = re.match(r"^\s*(~{3,}|\x60{3,})", l)
        if fence_start:
            token = fence_start[1]
            if not fence:
                fence = token
            elif token[0] == fence[0] and len(token) >= len(fence):
                fence = ""
            continue
        if fence:
            continue
        h = re.match(r"^#{1,6}\s+(.+?)\s*$", l)
        if h:
            heading = h[1].casefold().strip()
            num = i
        out[i] = (num, heading, l)
    return out


DEMO = re.compile(
    r"\b(?:examples?|optional|alternative|sample|demo|troubleshooting|appendix|fallback|illustration)\b|示例|可选|例如|备选|排错|演示",
    re.I,
)
CONTROL = re.compile(
    r"\b(?:unless|otherwise|maybe|might|may|optional|optionally|sometimes|instead|already|never|skip|fallback|not required|do not|don.t|avoid|either|or)\b|如有|若有|可选|不要|无需|跳过|避免|或者|亦可",
    re.I,
)
ORDER = re.compile(
    r"^\s*(?:(?=\d{1,3}[.)、])|(?:step\s+|步骤\s*)(?=\d{1,3}\s*[:：])|第\s*(?=\d{1,3}\s*步\s*[:：]))"
    r"(\d{1,3})(?:[.)、]|\s*(?:步\s*)?[:：])\s*(.*)$", re.I
)
READ = re.compile(
    r"^(?:(?:then|must|always)\s+)?(?:read\b|load\b|open\b|consume\b|parse\b|读取|打开|载入|加载)",
    re.I,
)
WRITE = re.compile(
    r"^(?:(?:then|must|always)\s+)?(?:generate\b|create\b|write\b|produce\b|save\b|生成|创建|写入|保存)",
    re.I,
)
INPUT = re.compile(
    r"(?:\buser\s+(?:(?:must|shall|should|needs? to|is required to)\s+)?(?:uploads?|suppl(?:y|ies)|provides?)\b|\buser[- ](?:provided|uploaded)\b|由用户(?:负责)?(?:上传|提供)|用户(?:应|必须|需|需要|负责|须|应当|务必)?(?:上传|提供))",
    re.I,
)
PRODUCED = re.compile(
    r"(?:\b(?:skill|workflow|script)\s+(?:must\s+|will\s+)?(?:creates?|generates?|produces?)\b|由(?:本\s*)?(?:skill|技能|流程)(?:负责)?(?:生成|创建)|(?:本\s*)?(?:skill|技能|流程)(?:必须|负责|将|会)(?:生成|创建))",
    re.I,
)
CHECK = re.compile(r"^(?:check\b|verify\b|ensure\b|if\b|when\b|检查|确认|若|如果|如|当)", re.I)
PAUSE = re.compile(r"\b(?:pause|stop|wait|halt)\b|暂停|停止|等待|中止", re.I)
ASK = re.compile(r"\b(?:ask|request|prompt|notify|remind|alert)\b|提示|请求|提醒|通知", re.I)
MISSING = re.compile(
    r"\b(?:missing|absent|unavailable|not uploaded|not provided|not found|hasn.t been uploaded)\b|缺失|没有上传|未(?:被)?上传|不存在|未提供|缺少|找不到",
    re.I,
)
FORBID = re.compile(r"\b(?:ignore|without|continue anyway)\b|忽略|继续执行|不停止", re.I)

# Only accept affirmative actions inside the missing-input branch. A loose search
# for verbs would accept negation, quoted instructions or actions in the else arm.
_Z_STOP = r"(?:暂停|停止|中止|等待)(?:执行|操作|处理|流程|运行|用户上传)?"
_Z_ASK = r"(?:提示|提醒|通知|请求|要求)(?:用户)?(?:重新上传|补充上传|补传|上传|提供|补充)?(?:该)?(?:文件|表格|输入)?"
_E_STOP = r"(?:stop|pause|wait|halt)(?: (?:execution|processing|the workflow|for (?:the )?upload))?"
_E_ASK = r"(?:ask|prompt|notify|remind|alert|request)(?: (?:the )?user)?(?: to (?:upload|provide|supply)(?: (?:the )?(?:input|file|spreadsheet|it))?)?"
_POSITIVE = re.compile(
    rf"(?:请|应|必须|先|立即)?(?:{_Z_STOP}(?:[，,、 ]*(?:并且|并|同时|再|且|然后|和)?[，,、 ]*){_Z_ASK}|"
    rf"{_Z_ASK}(?:[，,、 ]*(?:并且|并|同时|再|且|然后|和)?[，,、 ]*){_Z_STOP})|"
    rf"(?:(?:please|must|immediately) )?(?:{_E_STOP}(?:,? (?:and |then )?){_E_ASK}|{_E_ASK}(?:,? (?:and |then )?){_E_STOP})",
    re.I,
)
_BYPASS = re.compile(
    rf"(?:不(?:要)?{_Z_STOP}[，,、 ]*(?:也|并|且)?不(?:要)?{_Z_ASK}(?:[，, ]*(?:直接|仍|照常)?继续(?:读取|执行|运行)?(?:\s*FILE|文件|该文件)?)?|"
    rf"(?:仍然|仍|直接|照常)?(?:继续|直接)(?:读取|执行|运行)(?:\s*FILE|该文件|文件)?|"
    rf"(?:do not|don.t|never) {_E_STOP}(?:,? (?:or|and) (?:(?:do not|don.t|never) )?){_E_ASK}|"
    r"(?:continue|proceed|read)(?: anyway| reading| with the read)?(?: FILE| it)?)",
    re.I,
)


def clean(l):
    return re.sub(r"[*_]{2}|\x60", "", l.strip()).strip(" -•")


def guard_action(body):
    # Strip the target first so a filename such as missing.csv cannot act as a condition.
    line = clean(RESOURCE.sub(" FILE ", body))
    line = re.sub(r"\s+", " ", line).strip(" .。!！")
    missing = list(MISSING.finditer(line))
    if len(missing) != 1:
        return "guard_unknown"
    match = missing[0]
    before = line[: match.start()].strip()
    # Do not interpret "not missing", "if uploaded ... otherwise missing" or
    # "do not pause if missing" as positive stop conditions.
    if not re.fullmatch(
        r"(?:(?:检查|确认)\s*FILE\s*(?:是否上传|是否存在)?[，,:：。 ]*)?(?:(?:如果|若|如|当)\s*(?:FILE\s*)?(?:用户|文件|输入|仍|尚)?|FILE\s*)|"
        r"(?:(?:check|verify|ensure)\s+FILE[.,: ]+)?(?:if|when)(?: (?:the )?(?:FILE|file|input|it|upload))?(?: (?:is|was|has been))?",
        before,
        re.I,
    ):
        return "guard_unknown"
    tail = line[match.end() :].lstrip(" ,，:：、")
    tail = re.sub(r"^(?:(?:时|则|就|该文件|文件|FILE)[ ，,：:]*|then )+", "", tail, flags=re.I)
    if _POSITIVE.fullmatch(tail):
        return "guard"
    if _BYPASS.fullmatch(tail):
        return "bypass"
    return "guard_unknown"


PLAN_TITLE = re.compile(
    r"(?:steps?|instructions?|workflow|procedure|process|操作步骤|步骤|工作流程|执行流程|流程|操作流程)",
    re.I,
)


def ordered(text):
    """A whole plan is preferred. Local order is provable in an isolated section.

    Only recover an explicit write/read pair within the same linear section.
    Never use local absence to prove a missing guard or an omitted producer.
    """
    plans, skipped = single_plan(text)
    if not skipped:
        return plans, None
    if skipped not in ("multiple_numbered_sections", "other_preconditions_or_steps"):
        return [], skipped
    lines = section(text)
    headings = [n for n, (h, title, _) in lines.items() if n == h]
    physical = text.splitlines()
    isolated = []
    for i, start in enumerate(headings):
        if not PLAN_TITLE.fullmatch(lines[start][1]):
            continue
        end = headings[i + 1] if i + 1 < len(headings) else len(physical) + 1
        # Include code fences and non-numbered text in the scope check. Those can
        # contain additional actions which the numbered-list extractor cannot order.
        body = physical[start : end - 1]
        if not body or any(line.strip() and not ORDER.match(line) for line in body):
            continue
        local, why = single_plan("\n".join(physical[start - 1 : end - 1]))
        if why:
            continue
        outside = "\n".join(physical[: start - 1] + physical[end - 1 :])
        for path, seq in local:
            if set(op for _, op in seq) != {"read", "write"}:
                continue
            if pp.basename(path).casefold() in outside.casefold():
                continue
            isolated.append((path, [(n + start - 1, op) for n, op in seq]))
    # Keep a coverage note for unsupported sections even if one pair succeeded.
    return isolated, skipped


def single_plan(text):
    """Use a single unambiguous numbered plan and one resource per operation."""
    lines = section(text)
    decl = defaultdict(list)
    plans = defaultdict(list)
    for i, (h, title, l) in lines.items():
        if DEMO.search(title):
            continue
        p = names(l)
        if len(p) == 1 and not ORDER.match(l) and not CONTROL.search(l):
            if INPUT.search(l):
                decl[p[0]].append((i, "user"))
            if PRODUCED.search(l):
                decl[p[0]].append((i, "generated"))
        m = ORDER.match(l)
        if m:
            plans[h].append((i, int(m[1]), m[2], title))
    if not plans:
        return [], None
    steps = [group for group in plans.values() if PLAN_TITLE.fullmatch(group[0][3])]
    if len(steps) > 1:
        return [], "multiple_numbered_sections"
    if not steps:
        return [], "unbound_ordered_list"
    group = steps[0]
    if len(plans) > 1:
        return [], "multiple_numbered_sections"
    if [v for _, v, _, _ in group] != list(range(1, len(group) + 1)):
        return [], "nonsequential_numbering"
    ops = defaultdict(list)
    for i, n, body, title in group:
        p = names(body)
        line = clean(body)
        if len(p) != 1 or DEMO.search(body):
            return [], "ambiguous_step"
        if CHECK.search(line):
            op = guard_action(body)
            if op == "bypass" and re.search(r"读取|\bread(?:ing)?\b", RESOURCE.sub("", body), re.I):
                ops[p[0]].append((i, "read"))
        elif CONTROL.search(body) or FORBID.search(body):
            return [], "ambiguous_step"
        elif re.search(
            r"\b(?:and|then)\s+(?:read|load|generate|write|create)|再(?:读取|加载|生成|写入)",
            line,
            re.I,
        ):
            return [], "multiple_actions"
        elif re.search(
            r"\b(?:if|unless|when|before|after)\b|如果|此前|之前|之后|完成后", line, re.I
        ):
            return [], "conditional_step"
        elif READ.search(line):
            op = "read"
        elif WRITE.search(line):
            op = "write"
        else:
            return [], "unsupported_step"
        ops[p[0]].append((i, op))
    # Do not infer the absence of a guard when it may appear in unparsed prose.
    numbered = {i for i, _, _, _ in group}
    for j, (_, heading, l) in lines.items():
        if j in numbered or DEMO.search(heading) or l.startswith("#"):
            continue
        if (
            CHECK.search(clean(l))
            or PAUSE.search(l)
            or ASK.search(l)
            or WRITE.search(clean(l))
            or READ.search(clean(l))
        ):
            return [], "other_preconditions_or_steps"
    out = []
    for p, seq in ops.items():
        events = sorted(decl[p] + seq)
        if not any(a == "read" for _, a in seq):
            continue
        out.append((p, events))
    return out, None


class Unsupported(Exception):
    pass


def script_ops(code, filename, tree=None):
    """Only imported pathlib.Path, literal components, unconditional calls and a main guard.
    Parse AST as data. No imports, evaluation, subprocess or execution of package code.
    """
    tree = tree or ast.parse(code)
    paths = {}
    imported = False
    ops = defaultdict(list)

    def path_expr(e):
        if isinstance(e, ast.Name) and e.id in paths:
            return paths[e.id]
        if isinstance(e, ast.Call) and not e.keywords:
            fn = e.func
            if (
                isinstance(fn, ast.Name)
                and fn.id == "Path"
                and imported
                and len(e.args) == 1
                and isinstance(e.args[0], ast.Name)
                and e.args[0].id == "__file__"
            ):
                return filename
            if isinstance(fn, ast.Attribute) and fn.attr == "resolve" and not e.args:
                return path_expr(fn.value)
        if isinstance(e, ast.Attribute) and e.attr == "parent":
            base = path_expr(e.value)
            if not base:
                raise Unsupported()
            return pp.dirname(base)
        if isinstance(e, ast.BinOp) and isinstance(e.op, ast.Div):
            a = path_expr(e.left)
            b = e.right
            if (
                isinstance(b, ast.Constant)
                and isinstance(b.value, str)
                and re.fullmatch(r"[\w./-]+", b.value)
                and not b.value.startswith("/")
                and ".." not in b.value.split("/")
            ):
                return pp.normpath(pp.join(a, b.value))
        raise Unsupported()

    def expr(e, i, name=None):
        if isinstance(e, ast.Call) and isinstance(e.func, ast.Attribute):
            fn = e.func.attr
            if fn in ("write_text", "read_text", "write_bytes", "read_bytes"):
                if any(
                    k.arg != "encoding" or not isinstance(k.value, ast.Constant) for k in e.keywords
                ):
                    raise Unsupported()
                if fn.startswith("write"):
                    if (
                        len(e.args) != 1
                        or not isinstance(e.args[0], ast.Constant)
                        or name is not None
                    ):
                        raise Unsupported()
                    if not isinstance(e.args[0].value, str if fn == "write_text" else bytes):
                        raise Unsupported()
                    action = "write"
                else:
                    if e.args:
                        raise Unsupported()
                    action = "read"
                ops[path_expr(e.func.value)].append((i, action))
                return
        if name is not None:
            paths[name] = path_expr(e)
        elif not isinstance(e, ast.Constant):
            raise Unsupported()

    def walk(stmts, depth=0):
        nonlocal imported
        for s in stmts:
            if (
                isinstance(s, ast.ImportFrom)
                and not s.level
                and s.module == "pathlib"
                and len(s.names) == 1
                and s.names[0].name == "Path"
                and s.names[0].asname is None
            ):
                imported = True
            elif isinstance(s, ast.Expr):
                expr(s.value, s.lineno)
            elif (
                isinstance(s, ast.Assign)
                and len(s.targets) == 1
                and isinstance(s.targets[0], ast.Name)
            ):
                n = s.targets[0].id
                if n in ("Path", "__file__", "__name__"):
                    raise Unsupported()
                paths.pop(n, None)
                expr(s.value, s.lineno, n)
            elif (
                not depth
                and isinstance(s, ast.If)
                and not s.orelse
                and ast.unparse(s.test) == "__name__ == '__main__'"
            ):
                walk(s.body, 1)
            else:
                raise Unsupported()

    walk(tree.body)
    if not imported:
        raise Unsupported()
    return dict(ops)
