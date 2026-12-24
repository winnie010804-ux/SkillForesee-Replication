"""Distinguish observed path relations from defect evidence."""

import posixpath as path
import re
from collections import Counter, defaultdict

from . import scan


def one_edit(a, b):
    if len(a) > len(b):
        a, b = b, a
    if len(b) - len(a) > 1:
        return False
    if len(a) == len(b):
        return sum(x != y for x, y in zip(a, b)) == 1
    i = next((k for k, x in enumerate(a) if x != b[k]), len(a))
    return a[i:] == b[i + 1 :]


def stem(n):
    return path.splitext(path.basename(n))[0].casefold()


def suffix(n):
    return path.splitext(n)[1].casefold()


def neighbor(a, b):
    x, y = stem(a), stem(b)
    if min(len(x), len(y)) < 5 or suffix(a) != suffix(b):
        return False
    if re.findall(r"\d+", x) != re.findall(r"\d+", y):
        return False
    return one_edit(x, y)


def context(line, c):
    # A context cue can request review. It cannot prove a dependency or a defect.
    start = line.find(c["link"])
    prefix = line[:start].rstrip(" \t\x60*_") if start >= 0 else ""
    if re.search(
        r"(?i)(?:\boutput|输出(?:文件)?|生成文件)\s*[:：]$|(?:\b(?:write|save|export|generate|create)\b|写入|保存到|生成到)\s*(?:(?:to|at|as)\s*)?$",
        prefix,
    ):
        return "possible_output"
    if re.search(r"(?i)(?:^|\s)(?:python3?|bash|node|sh)\s*$", prefix):
        return "command_reference"
    return "code_context" if c["code_block"] else "document_reference"


def analyze(files, complete=False, decoded=None):
    old = scan.scan(files, complete, decoded)
    complete = old["complete"]
    by_dir = defaultdict(list)
    for n in sorted(files):
        by_dir[path.dirname(n), suffix(n)].append(n)
    texts = {}
    records = []
    for c in old["checks"]:
        if c["rule"] != "path":
            continue
        file = c["file"]
        if file not in texts:
            texts[file] = (
                decoded[0][file] if decoded else files[file].decode("utf-8-sig")
            ).splitlines()
        ctx = context(texts[file][c["line"] - 1], c)
        near = list(c["similar"])
        level = "normalized" if near else None
        if c["state"] == "T2_candidate":
            near = sorted(
                {
                    q
                    for p in c["paths"]
                    for q in by_dir[path.dirname(p), suffix(p)]
                    if neighbor(p, q) and path.basename(q).lower() != "skill.md"
                }
            )
            if near:
                level = "single_edit"
        if c["found"]:
            relation = "V"
        elif not c["paths"] or not complete or len(near) > 1:
            relation = "U"
        elif near:
            relation = "similar"
        else:
            relation = "gap"
        if relation == "V":
            review = "path_exists_only"
        elif ctx == "possible_output":
            review = "check_generation_responsibility"
        elif len(near) > 1:
            review = "ambiguous_alternatives"
        elif relation == "similar":
            review = "verify_resource_identity"
        elif relation == "gap":
            review = "verify_delivery_obligation_and_equivalents"
        else:
            review = "insufficient_scope"
        row = {k: v for k, v in c.items() if k not in ("state", "similar")}
        row.update(
            relation=relation,
            context=ctx,
            review=review,
            alternatives=near,
            match_basis=level,
            defect_status="not_assessed" if relation == "V" else "U",
        )
        records.append(row)
    return dict(
        tree_digest=old["tree_digest"],
        declared_complete=old["declared_complete"],
        complete=complete,
        markdown=old["markdown"],
        unread=old["unread"],
        other_checks=[c for c in old["checks"] if c["rule"] != "path"],
        path_counts=dict(Counter(c["relation"] for c in records)),
        paths=records,
    )
