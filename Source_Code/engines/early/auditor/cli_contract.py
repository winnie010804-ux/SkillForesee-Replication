"""Read a small declarative subset of argparse as data. Never import a sample."""

import argparse
import ast
import contextlib
import io
import math
import re
import shlex


class Unknown(ValueError):
    pass


def need(ok, why="dynamic_contract"):
    if not ok:
        raise Unknown(why)


def words(line):
    need(not re.search(r"[<>\x60$|;&*?{}\[\]\n\\]|\.\.\.|…", line), "shell_or_template")
    try:
        return shlex.split(line, comments=True)
    except ValueError:
        raise Unknown("shell_or_template")


def declarations(text, tree=None):
    try:
        tree = tree or ast.parse(text)
    except (SyntaxError, ValueError, RecursionError):
        raise Unknown("syntax")
    cs = [n for n in ast.walk(tree) if isinstance(n, ast.Call)]
    name = lambda c: getattr(c.func, "attr", getattr(c.func, "id", ""))
    ps = [c for c in cs if name(c) == "ArgumentParser"]
    need(
        len(ps) == 1
        and not any(
            name(c)
            in (
                "add_subparsers",
                "add_argument_group",
                "add_mutually_exclusive_group",
                "parse_known_args",
                "set_defaults",
                "add_subparser",
            )
            for c in cs
        ),
        "unsupported_parser",
    )
    p = ps[0]
    # A coincidentally named method must not inherit the argparse contract.
    fn = p.func
    plain = (
        isinstance(fn, ast.Name)
        and fn.id == "ArgumentParser"
        and any(
            isinstance(n, ast.ImportFrom)
            and not n.level
            and n.module == "argparse"
            and any(a.name == "ArgumentParser" and not a.asname for a in n.names)
            for n in ast.walk(tree)
        )
    )
    qualified = (
        isinstance(fn, ast.Attribute)
        and isinstance(fn.value, ast.Name)
        and fn.attr == "ArgumentParser"
        and any(
            isinstance(n, ast.Import)
            and any(a.name == "argparse" and (a.asname or a.name) == fn.value.id for a in n.names)
            for n in ast.walk(tree)
        )
    )
    need(plain or qualified, "unbound_argparse")
    need(
        not p.args
        and all(
            k.arg in ("description", "prog", "epilog", "formatter_class", "usage")
            for k in p.keywords
        )
    )
    parents = {n: a for a in ast.walk(tree) for n in ast.iter_child_nodes(a)}
    assign = parents[p]
    need(
        isinstance(assign, ast.Assign)
        and len(assign.targets) == 1
        and isinstance(assign.targets[0], ast.Name)
    )
    var = assign.targets[0].id
    scope = parents[assign]
    need(isinstance(scope, (ast.Module, ast.FunctionDef, ast.If)))

    def bound(c):
        return (
            isinstance(c.func, ast.Attribute)
            and isinstance(c.func.value, ast.Name)
            and c.func.value.id == var
        )

    parse = [c for c in cs if name(c) == "parse_args"]
    need(len(parse) == 1 and bound(parse[0]) and not parse[0].args and not parse[0].keywords)
    declarations = sorted((c for c in cs if name(c) == "add_argument"), key=lambda c: c.lineno)
    need(declarations, "no_declarations")
    parser = argparse.ArgumentParser(prog="fixture", add_help=True)
    fields = {}
    alias = {}
    properties = {}
    required = []
    positions = []
    optional_seen = False
    for c in declarations:
        need(
            bound(c)
            and isinstance(parents[c], ast.Expr)
            and parents[parents[c]] is scope
            and assign.lineno < c.lineno < parse[0].lineno
        )
        need(c.args and all(isinstance(a, ast.Constant) and type(a.value) == str for a in c.args))
        names = [a.value for a in c.args]
        pos = not names[0].startswith("-")
        need(
            (len(names) == 1 and re.fullmatch(r"[\w-]+", names[0]))
            if pos
            else all(re.fullmatch(r"--?[\w-]+", s) for s in names)
        )
        key = names[0] if pos else next((n for n in names if n.startswith("--")), names[0])
        need(key not in fields and not any(n in alias or n in ("-h", "--help") for n in names))
        kw = {k.arg: k.value for k in c.keywords}
        need(
            kw.keys() <= set("help default metavar dest action type required choices nargs".split())
        )
        kind = ast.unparse(kw["type"]) if "type" in kw else "str"
        need(kind in ("str", "int", "float", "Path", "pathlib.Path"), "custom_type")
        conv = {"int": int, "float": float}.get(kind, str)
        try:
            args = {
                k: ast.literal_eval(v)
                for k, v in kw.items()
                if k in ("action", "required", "choices", "nargs")
            }
        except (ValueError, TypeError):
            raise Unknown("nonliteral")
        action = args.get("action", "store")
        flag = action in ("store_true", "store_false")
        need(
            action == "store" or (flag and not pos and "choices" not in args and "type" not in kw),
            "unsupported_action",
        )
        need("nargs" not in args or (pos and args["nargs"] == "?"), "nargs")
        need(type(args.get("required", False)) == bool and not (pos and "required" in args))
        if not flag:
            args["type"] = conv
        if pos:
            need(not optional_seen)
            optional_seen = "nargs" in args
            positions.append(key)
        if (pos and not optional_seen) or args.get("required", False):
            required.append(key)
        node = {
            "type": "boolean" if flag else {int: "integer", float: "number", str: "string"}[conv]
        }
        if "choices" in args:
            opts = args["choices"]
            need(
                isinstance(opts, (tuple, list))
                and opts
                and all(type(x) == conv and (conv != float or math.isfinite(x)) for x in opts)
            )
            node["enum"] = list(dict.fromkeys(opts))
            need(not optional_seen or not pos)
        properties[key] = node
        fields[key] = flag, conv
        if not pos:
            alias.update(dict.fromkeys(names, key))
        try:
            parser.add_argument(*names, **args)
        except (ValueError, TypeError, argparse.ArgumentError):
            raise Unknown("invalid_reference")
    schema = dict(
        type="object", required=required, properties=properties, additionalProperties=False
    )
    return parser, schema, alias, fields, positions


def encode(model, argv):
    parser, schema, alias, fields, positions = model
    obj = {}
    i = j = 0
    while i < len(argv):
        token = argv[i]
        i += 1
        if token.startswith("-"):
            opt, eq, val = token.partition("=")
            if (
                re.fullmatch(r"--[A-Za-z][\w-]*", opt)
                and opt not in alias
                and not any(a.startswith(opt) for a in [*alias, "--help"])
            ):
                # This one token already violates the closed contract.
                # argparse also rejects it, even with automatic abbreviations enabled.
                obj[opt] = True
                return obj, schema
            need(opt in alias and opt not in ("--help", "-h"), "unknown_or_abbreviated_flag")
            key = alias[opt]
            if fields[key][0]:
                need(not eq, "boolean_value")
                val = True
            elif not eq:
                need(i < len(argv) and not argv[i].startswith("-"), "option_value")
                val = argv[i]
                i += 1
        else:
            need(j < len(positions), "extra_positional")
            key, val = positions[j], token
            j += 1
        need(key not in obj, "repeated")
        flag, conv = fields[key]
        if not flag:
            try:
                val = conv(val)
            except (ValueError, OverflowError):
                val = None
            if type(val) == float:
                need(math.isfinite(val))
        obj[key] = val
    return obj, schema


def reference(model, argv):
    with contextlib.redirect_stderr(io.StringIO()), contextlib.redirect_stdout(io.StringIO()):
        try:
            model[0].parse_args(argv)
            return "V"
        except SystemExit as ex:
            need(ex.code == 2, "help")
            return "I"
