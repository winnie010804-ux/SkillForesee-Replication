"""Bounded joins of consecutive CSV producer/consumer scripts in a numbered plan."""
import ast
import re
import posixpath as pp
from . import flow
from .reporting import atom

CALL = re.compile(r"(?:run |execute |运行\s*|执行\s*)?`?python3?\s+(scripts/[\w./-]+\.py)`?", re.I)


def literal(node):
    return node.value if isinstance(node, ast.Constant) and type(node.value) is str else None


def contract(m, entry, script):
    tree = m.parse(script)
    if not tree or len(tree.body) not in (2, 3):
        return
    imp = tree.body[0]
    if not isinstance(imp, (ast.Import, ast.ImportFrom)) or len(imp.names) != 1:
        return
    imported = imp.names[0]
    module = imported.asname or imported.name
    if isinstance(imp, ast.Import) and imported.name == "csv":
        reader, writer = module+".DictReader", module+".DictWriter"
    elif isinstance(imp, ast.ImportFrom) and imp.module == "csv" and not imp.level:
        reader = module if imported.name == "DictReader" else None
        writer = module if imported.name == "DictWriter" else None
    else:
        return
    if module == "open":
        return
    block = tree.body[1]
    if len(tree.body) == 3:
        # Inline a direct, zero-argument wrapper only. Never execute the function.
        if not (isinstance(block, ast.FunctionDef) and not block.decorator_list
                and not ast.unparse(block.args) and not block.returns
                and not getattr(block, "type_params", [])
                and block.name not in (module, "open") and len(block.body) == 1
                and ast.unparse(tree.body[2]) == block.name + "()"):
            return
        block = block.body[0]
    if not isinstance(block, ast.With) or len(block.items) != 1:
        return
    item = block.items[0]
    call = item.context_expr
    if not (isinstance(call, ast.Call) and ast.unparse(call.func) == "open"
            and len(call.args) in (1, 2) and isinstance(item.optional_vars, ast.Name)
            and all(k.arg == "newline" and literal(k.value) == "" for k in call.keywords)):
        return
    path = literal(call.args[0])
    mode = literal(call.args[1]) if len(call.args) == 2 else "r"
    if not path or not re.fullmatch(r"[\w./-]+\.csv", path) or ".." in path.split("/"):
        return
    target = m.bind(entry, path)
    if not target or item.optional_vars.id == module:
        return
    handle = item.optional_vars.id
    if mode == "w" and len(block.body) >= 2:
        decl, write, *records = block.body
        if not (isinstance(decl, ast.Assign) and len(decl.targets) == 1
                and isinstance(decl.targets[0], ast.Name) and isinstance(decl.value, ast.Call)
                and ast.unparse(write) == decl.targets[0].id + ".writeheader()"):
            return
        ctor = decl.value
        if not (ast.unparse(ctor.func) == writer and len(ctor.args) == 1
                and ast.unparse(ctor.args[0]) == handle and len(ctor.keywords) == 1
                and ctor.keywords[0].arg == "fieldnames"):
            return
        fields = ctor.keywords[0].value
        if not isinstance(fields, (ast.List, ast.Tuple)):
            return
        cols = [literal(x) for x in fields.elts]
        if cols and all(cols) and len(set(cols)) == len(cols):
            for stmt in records:
                if not (isinstance(stmt, ast.Expr) and isinstance(stmt.value, ast.Call)
                        and ast.unparse(stmt.value.func) == decl.targets[0].id+".writerow"
                        and not stmt.value.keywords and len(stmt.value.args) == 1
                        and isinstance(stmt.value.args[0], ast.Dict)):
                    return
                row = stmt.value.args[0]
                if any(literal(k) not in cols for k in row.keys) or not all(isinstance(v, ast.Constant) for v in row.values):
                    return
            return "write", target, cols, m.ev(script, fields.lineno, "written_header")
    if mode == "r" and len(block.body) == 1:
        loop = block.body[0]
        if not (isinstance(loop, ast.For) and not loop.orelse and isinstance(loop.target, ast.Name)
                and reader and ast.unparse(loop.iter) == f"{reader}({handle})"):
            return
        cols = []
        for stmt in loop.body:
            if not (isinstance(stmt, ast.Assign) and len(stmt.targets) == 1
                    and isinstance(stmt.targets[0], ast.Name) and stmt.targets[0].id != loop.target.id
                    and isinstance(stmt.value, ast.Subscript)
                    and ast.unparse(stmt.value.value) == loop.target.id and literal(stmt.value.slice)):
                return
            cols.append(literal(stmt.value.slice))
        if cols:
            return "read", target, cols, m.ev(script, loop.lineno, "required_keys")


def review(m, entry):
    sections = {}
    for line, (heading, title, raw) in m.sections[entry].items():
        if flow.PLAN_TITLE.fullmatch(title) and raw.strip() and line != heading:
            sections.setdefault(heading, []).append((line, raw))
    if len(sections) != 1:
        return
    steps = next(iter(sections.values()))
    if len(steps) != 2 or steps[1][0] != steps[0][0] + 1:
        return
    pair = []
    for i, (line, raw) in enumerate(steps, 1):
        step = flow.ORDER.match(raw)
        cmd = CALL.fullmatch(step[2].strip()) if step and int(step[1]) == i else None
        if not cmd or ".." in cmd[1].split("/"):
            return
        script = m.bind(entry, cmd[1])
        spec = contract(m, entry, script) if script else None
        if not spec:
            return
        pair.append((*spec, m.ev(entry, line, "ordered_script")))
    if pair[0][1] != pair[1][1] or pair[0][0] == pair[1][0]:
        return
    reader, writer = sorted(pair, key=lambda x: x[0])
    target = reader[1]
    root = pp.dirname(entry)
    ev = [x for step in pair for x in (step[4], step[3])]
    ids = [m.fact("operation", s[4], s[0]+":"+target, columns=s[2]) for s in pair]
    m.link(ids[0], "next", ids[1])
    for uid, s in zip(ids, pair):
        m.link(uid, "generates" if s[0]=="write" else "reads", m.resource(target))
    first = pair[0][0] == "write"
    certain = m.complete and m.fresh and not set(m.roles.get((root,target), {})) & {"user","bundle"}
    state = "V" if first or target in m.files else "T4" if certain else "U"
    yield atom(root,target,"T4",state,"csv_order","static_plan",ev,
               {"V":"读取前已有文件或生成步骤。","T4":"全新环境下先读后写，包内无该文件。",
                "U":"初始文件状态不确定。"}[state],"核对初始输入和目录完整性。" if state=="U" else "",basis=ids)
    if first:
        missing = sorted(set(reader[2])-set(writer[2]))
        yield atom(root,target,"T5","T5" if missing else "V","csv_schema","static_contract",ev,
                   "下游按列读取，但上游表头缺少 "+", ".join(missing) if missing else "上游表头覆盖下游列名。",
                   basis=ids)
