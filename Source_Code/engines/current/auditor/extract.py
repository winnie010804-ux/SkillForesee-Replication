"""Deterministic candidate extraction. Inputs are untrusted text, never commands."""

import csv
import datetime
import re
from http import HTTPStatus
from pathlib import Path

import yaml
from markdown_it import MarkdownIt

HERE = Path(__file__).resolve().parent
MD = MarkdownIt("commonmark")
CLI = re.compile(r"^(?:python3?)[ \t]+(?:\./)?(scripts/[\w./-]+\.py)(?:[ \t]|$)")
FRONT = re.compile(r"\A\ufeff?---[ \t]*\r?\n(.*?)^---[ \t]*\r?$", re.M | re.S)


def blocks(text):
    if "scripts/" not in text:
        return
    for token in MD.parse(text):
        if token.type != "fence" or token.info.strip().lower() not in (
            "",
            "bash",
            "sh",
            "shell",
            "zsh",
            "console",
            "terminal",
        ):
            continue
        start = token.map[0] + 2
        partial = ""
        rows = []
        for i, raw in enumerate(token.content.split("\n"), start):
            line = raw.strip()
            if not partial:
                first = i
            if line.endswith("\\"):
                partial += line[:-1] + " "
                continue
            line = (partial + line).strip().removeprefix("$ ").strip()
            partial = ""
            if line and not line.startswith("#"):
                rows.append((first, i, line))
        yield rows


# Read one top-level field as YAML nodes. No constructors or recursive aliases.
def tool_request(text):
    header = FRONT.match(text)
    if not header:
        return
    key = re.search(r"(?m)^allowed-tools[ \t]*:", header[1])
    if not key:
        return
    line = 2 + header[1][: key.start()].count("\n")
    try:
        node = yaml.compose(header[1], Loader=yaml.BaseLoader)
        if not isinstance(node, yaml.MappingNode):
            return line, [], "header"
        keys = [k.value for k, v in node.value if isinstance(k, yaml.ScalarNode)]
        if len(set(keys)) != len(node.value) or "<<" in keys:
            return line, [], "header"
        n = next(v for k, v in node.value if k.value == "allowed-tools")
        if isinstance(n, yaml.ScalarNode):
            if re.search(r"[^A-Za-z0-9_().,\s*:/+-]", n.value) or "(" in n.value or ")" in n.value:
                # keep an entire qualified entry opaque including spaces and commas
                parts = []
                depth = 0
                tmp = ""
                for ch in n.value + " ":
                    depth += (ch == "(") - (ch == ")")
                    if depth < 0:
                        return line, [], "ambiguous"
                    if not depth and (ch.isspace() or ch == ","):
                        if tmp:
                            parts.append(tmp)
                        tmp = ""
                    else:
                        tmp += ch
                if depth:
                    return line, [], "ambiguous"
            else:
                parts = re.split(r"[,\s]+", n.value.strip())
            shape = "string"
        elif isinstance(n, yaml.SequenceNode) and all(
            isinstance(t, yaml.ScalarNode) for t in n.value
        ):
            parts = [t.value.strip() for t in n.value]
            shape = "list"
        else:
            return line, [], "ambiguous"
        if not parts or not all(parts):
            return line, [], "empty"
        names = sorted(
            set(p if re.fullmatch(r"[A-Za-z][A-Za-z0-9_-]*", p) else "<opaque>" for p in parts)
        )
        return line, names, shape
    except (yaml.YAMLError, StopIteration, RecursionError):
        return line, [], "header"


def phrases():
    with (HERE / "http-status-codes-1.csv").open(encoding="utf8", newline="") as f:
        names = {
            int(r["Value"]): r["Description"].lower()
            for r in csv.DictReader(f)
            if r["Value"].isdigit()
        }
    ref = {x.phrase.lower(): int(x) for x in HTTPStatus}
    # Every allowed pair must have a second reference for the same code.
    choices = {name: code for code, name in names.items() if ref.get(name) == code}
    for code in (413, 414, 416, 422):
        choices[names[code]] = code
        choices[HTTPStatus(code).phrase.lower()] = code
    return choices, ref


CODES, PY_CODES = phrases()
PHRASE = "|".join(re.escape(p) for p in sorted(CODES, key=lambda p: (-len(p), p)))
HTTP = re.compile(r"(?i)(?<![\w.])([1-5]\d\d)[ \t:|*\x60\-–—()]{1,8}(" + PHRASE + r")\b")
WEEK = ["Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday", "Sunday"]
DAY = "(" + "|".join(x[:3] + "(?:" + x[3:] + ")?" for x in WEEK) + ")"
DATE = r"(20\d\d-\d\d-\d\d)"
SEP = r"[ (),\t|*\x60\-]{1,7}"
CAL = re.compile(r"(?i)\b(?:" + DATE + SEP + DAY + "|" + DAY + SEP + DATE + r")\b")


def facts(text, sql):
    if not re.search(r"(?<!\w)[1-5]\d\d\b|20\d\d-\d\d-", text):
        return
    for lineno, line in enumerate(text.split("\n"), 1):
        for m in HTTP.finditer(line):
            num = int(m[1])
            name = m[2].lower()
            code = CODES[name]
            # Single-word phrases can appear as ordinary prose, e.g. "300 found".
            context = bool(
                re.search(
                    r"\b(?:https?|status(?:es)?|response|request|REST|endpoint|API|HTTPStatus|status_code|GET|POST|PUT|PATCH|DELETE)\b|状态码|响应码",
                    line,
                    re.I,
                )
            )
            strict = context or " " in name or m[2] == "OK"
            std = PY_CODES.get(name)
            if std is None:
                std = {
                    "content too large": 413,
                    "uri too long": 414,
                    "range not satisfiable": 416,
                    "unprocessable content": 422,
                }.get(name)
            yield "http", lineno, m.start() + 1, name, num, code, std, strict
        for m in CAL.finditer(line):
            day, wd = m[1] or m[4], m[2] or m[3]
            actual = next(i for i, n in enumerate(WEEK) if n.lower().startswith(wd.lower()))
            try:
                expected = datetime.date.fromisoformat(day).weekday()
                ref = (int(sql.execute("select strftime('%w',?)", (day,)).fetchone()[0]) + 6) % 7
            except ValueError:
                expected = ref = None
            yield (
                "calendar",
                lineno,
                m.start() + 1,
                day,
                actual,
                expected,
                ref,
                expected is not None,
            )
