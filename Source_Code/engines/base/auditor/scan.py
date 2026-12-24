"""Read-only package scanner. No case descriptions, diffs, test labels or repository code execution."""

import collections
import hashlib
import posixpath
import re
import stat
import zipfile
from pathlib import Path
from urllib.parse import unquote

from . import audit_core


def sha(data):
    return hashlib.sha256(data).hexdigest()


def tree_hash(files):
    h = hashlib.sha256()
    for n, b in sorted(files.items()):
        h.update(n.encode() + b"\x00" + hashlib.sha256(b).digest())
    return h.hexdigest()


def read(source):
    """Support a folder, single markdown, ordinary zip, or git export with a wrapper folder."""
    p = Path(source)
    files = {}
    skipped = []
    if p.is_symlink():
        raise ValueError("Root symlink not accepted")
    if p.is_dir():
        # Do not silently treat excluded directories as a complete inventory.
        def visit(folder):
            try:
                children = sorted(folder.iterdir())
            except OSError:
                skipped.append(folder.relative_to(p).as_posix())
                return
            for f in children:
                n = f.relative_to(p).as_posix()
                try:
                    if f.is_symlink():
                        skipped.append(n)
                    elif f.is_dir():
                        visit(f)
                    elif f.is_file() and f.stat().st_size <= 16000000:
                        files[n] = f.read_bytes()
                    else:
                        skipped.append(n)
                except OSError:
                    skipped.append(n)

        visit(p)
    elif p.name.lower().endswith(".md"):
        files[p.name] = p.read_bytes()
        skipped = ["single_document"]
    else:
        with zipfile.ZipFile(p) as z:
            info = z.infolist()
            if len(info) > 50000 or sum(i.file_size for i in info) > 200000000:
                raise ValueError("Archive exceeds limits")
            for i in info:
                if i.is_dir():
                    continue
                name = i.filename
                if (
                    any(s in ("", ".", "..") for s in name.split("/"))
                    or "\\" in name
                    or name in files
                ):
                    raise ValueError("Invalid or duplicate entry")
                if stat.S_ISLNK(i.external_attr >> 16) or i.file_size > 16000000:
                    skipped.append(name)
                    continue
                files[name] = z.read(i)
            roots = {n.split("/")[0] for n in files}
            if len(roots) == 1 and all("/" in n for n in files):
                files = {n.split("/", 1)[1]: b for n, b in files.items()}
    for n in files:
        if n.endswith(".gitmodules") or files[n].startswith(
            b"version https://git-lfs.github.com/spec/"
        ):
            skipped.append(n)
    return files, skipped


def under(n, p):
    return not p or n.startswith(p + "/")


def join(p, q):
    return posixpath.normpath(posixpath.join(p, q))


def norm(n):
    return re.sub(r"[-_ ]", "", posixpath.basename(n)).casefold()


# Markdown destinations follow document-relative rules. Literal resource paths
# use the enclosing Skill, current document or an explicit checkout-root prefix.
LINK = re.compile(r'\[[^]\n]*\]\(\s*<?([^()\s>]+)>?(?:\s+"[^"]*")?\)')
LITERAL = re.compile(
    r"(?<![\w/.:$-])((?:\./)?(?:[\w.-]+/)*(?:references?|docs?|prompts?|scripts?|templates?|assets?|shared|resources?|examples?|data|schemas?|tools?)/[\w./-]+\.[A-Za-z0-9]{1,12})(?![\w/-])",
    re.I,
)
# A bare filename (no directory prefix) such as `topology-patterns.md` is only a
# resource reference when it is backtick-quoted and the line also carries a
# reading/invoking verb, so plain prose mentions of a name do not become path
# candidates. The backtick requirement keeps prose like "the foo.md file" and
# technology nouns like "Next.js" out of the candidate set.
BARE = re.compile(
    r"\x60(?=[\w.-]+\.(?:md|markdown|py|rb|sh|ps1|js|ts|json|yaml|yml|toml|ini)\x60)"
    r"([\w-]+(?:\.[\w-]+)*\.(?:md|markdown|py|rb|sh|ps1|js|ts|json|yaml|yml|toml|ini))\x60",
    re.I,
)
READING = re.compile(
    r"\b(?:read|load|open|run|see|consult|follow|reference|invoke|execute|import)\b|读取|阅读|参照|查阅|运行|执行|打开|加载|引用",
    re.I,
)


def references(line):
    ranges = []
    for match in LINK.finditer(line):
        ranges.append(match.span())
        target = unquote(match[1].split("#")[0].split("?")[0])
        if target and not target.startswith(("/", "~")) and re.fullmatch(r"[\w./-]+", target):
            yield "md", target
    for m in LITERAL.finditer(line):
        if any(i <= m.start() < j for i, j in ranges):
            continue
        if re.search(r"(?:https?://|[\w]+://)\S*$", line[: m.start()]):
            continue
        yield "literal", m[1]
    for m in BARE.finditer(line):
        if any(i <= m.start() < j for i, j in ranges):
            continue
        if re.search(r"(?:https?://|[\w]+://)\S*$", line[: m.start()]):
            continue
        if not READING.search(line):
            continue
        yield "literal", m[1]


def documents(files):
    """Strict decoding has the same scope in the scanner and the checks."""
    texts, unread = {}, []
    for path in sorted(files):
        if path.casefold().endswith((".md", ".py")):
            try:
                texts[path] = files[path].decode("utf-8-sig")
            except UnicodeDecodeError:
                unread.append(path)
    return texts, unread


def header_state(text):
    if text is None:
        return "U", ["invalid_utf8"], "unreadable"
    try:
        _, _, errors, parser = audit_core.frontmatter(text)
    except (RecursionError, OverflowError):
        return "U", ["parser_limit"], "unavailable"
    if parser == "unavailable" or any("重复元数据键" in e for e in errors):
        state = "U"
    else:
        state = "T1" if errors else "V"
    return state, errors, parser


def scan(files, complete=False, decoded=None):
    texts, unread = decoded or documents(files)
    declared = bool(complete)
    complete = declared and not unread
    entries = sorted(n for n in files if posixpath.basename(n).casefold() == "skill.md")
    roots = {posixpath.dirname(n) for n in entries}
    index = collections.defaultdict(list)

    def owning(n):
        p = posixpath.dirname(n)
        while True:
            if p in roots:
                return p
            if not p:
                return None
            p = posixpath.dirname(p)

    for n in sorted(files):
        p = owning(n)
        if p is not None:
            index[p, norm(n)].append(n)
    checks = []
    docs = 0

    def log(rule, state, src, line, **detail):
        checks.append(
            dict(
                rule=rule, state=state, file=src, line=line, source_sha256=sha(files[src]), **detail
            )
        )

    for n in entries:
        root = posixpath.dirname(n)
        if posixpath.basename(n) != "SKILL.md":
            if join(root, "SKILL.md") not in files:
                log(
                    "exact_entry",
                    "T6_candidate" if complete else "U",
                    n,
                    1,
                    expected=join(root, "SKILL.md"),
                )
        state, errors, parser = header_state(texts.get(n))
        log("header", state, n, 1, errors=[e.splitlines()[0] for e in errors], parser=parser)
    for src, data in sorted(files.items()):
        root = owning(src)
        if root is None or not src.lower().endswith(".md") or src not in texts:
            continue
        lines = texts[src].splitlines()
        docs += 1
        in_code = False
        for i, line in enumerate(lines, 1):
            if re.match(r"^\s*(?:\x60{3,}|~{3,})", line):
                in_code = not in_code
                continue
            for kind, link in dict.fromkeys(references(line)):
                rel = join(posixpath.dirname(src), link)
                anchors = [rel] if kind == "md" else [join(root, link), rel]
                if kind == "literal" and root and link.startswith(root + "/"):
                    anchors = [join("", link)]
                anchors = sorted(
                    {
                        t
                        for t in anchors
                        if t != ".."
                        and not t.startswith("../")
                        and under(t, root)
                        and owning(t) == root
                    }
                )
                found = [t for t in anchors if t in files]
                alternatives = []
                if not anchors:
                    state = "U"
                elif found:
                    state = "V"
                elif not complete:
                    state = "U"
                else:
                    alternatives = index.get((root, norm(link)), [])
                    if len(alternatives) == 1:
                        state = "T5_candidate"
                    elif len(alternatives) > 1:
                        state = "U"
                    else:
                        state = "T2_candidate"
                log(
                    "path",
                    state,
                    src,
                    i,
                    link=link,
                    syntax=kind,
                    code_block=in_code,
                    paths=anchors,
                    found=found,
                    similar=alternatives,
                )
    return dict(
        tree_digest=tree_hash(files),
        declared_complete=declared,
        complete=complete,
        files=len(files),
        entries=len(entries),
        markdown=docs,
        unread=unread,
        counts=dict(collections.Counter(c["state"] for c in checks)),
        checks=checks,
    )
