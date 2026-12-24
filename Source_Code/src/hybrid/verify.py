"""Evidence gates for local references. The model may propose a role, never a verdict."""
import posixpath as pp
import re

from markdown_it import MarkdownIt
from auditor import flow, scan
from auditor.purpose import Context
from auditor.reporting import digest, point
from src.evaluation.schema import require
from .extract import CREATE, ROLES, VERB

REQUIRED = re.compile(
    r"\b(?:must|shall|required to|always)\s+(?:read|load|open|run|include|consult|use)\b|"
    r"必须(?:读取|加载|打开|运行|使用|包含)", re.I)
BUNDLED = re.compile(
    r"^(?:\s*(?:the )?bundled (?:file|resource|template)|\s*随包(?:附带|提供|交付)的?)"
    r"[\s:*_：\x60]*$", re.I)
UNCERTAIN = re.compile(
    r"\b(?:unless|if|when|except|alternative|optionally|optional|example|sample|"
    r"might|could|not|don't|never|upload\w*|supplied by|provided by|instead)\b|"
    r"如需|仅当|若|假如|示例|反例|无需|不必|并非|可选|请勿|上传|提供者|用户提供|替代", re.I)


def explicit_obligation(item):
    prefix, _, suffix = item["text"].partition(item["link"])
    action = REQUIRED.search(prefix)
    return (action and BUNDLED.fullmatch(prefix[action.end():])
            and re.fullmatch(r"[\s\x60*_.,!。！]*", suffix))


def validate_delivery(data, tree):
    if data is None:
        return {}
    require(isinstance(data, dict) and set(data) == {"tree_digest","source","required"}
            and data["tree_digest"] == tree and isinstance(data["source"], str)
            and data["source"].strip() and isinstance(data["required"], dict),
            "unbound delivery contract")
    for path, alternatives in data["required"].items():
        require(isinstance(alternatives, list) and path not in alternatives,
                "list of distinct equivalent paths required")
        for name in [path, *alternatives]:
            require(isinstance(name, str) and bool(re.fullmatch(r"[\w./-]+", name))
                    and not name.startswith("/") and not set(name.split("/")) & {"", ".", ".."},
                    "invalid local contract path")
        require(len(set(alternatives)) == len(alternatives), "duplicate equivalent")
    return data["required"]


def link_in_document(text, line, href):
    for block in MarkdownIt().parse(text):
        if (block.type == "inline" and block.map and block.map[0] < line <= block.map[1]
                and any(t.type == "link_open" and t.attrGet("href") == href
                        for t in block.children or [])):
            return True
    return False


def canonical_doc(files, item):
    """R5b. A root link and matching title identify a misplaced relative Markdown link."""
    if item["syntax"] != "md" or len(item["alternatives"]) != 1:
        return []
    alt = item["alternatives"][0]
    if alt != item["link"].removeprefix("./") or not alt.endswith(".md"):
        return []
    if alt in item["targets"] or item["evidence"]["file"] == alt:
        return []
    links = scan.LINK.search(item["text"])
    if not links or links[1] != item["link"]:
        return []
    words = re.findall(r"\w+", links[0].split("]")[0].casefold())
    if len(words) < 2:
        return []
    ev = item["evidence"]
    if not link_in_document(files[ev["file"]].decode("utf-8-sig"), ev["line"], item["link"]):
        return []
    dest = files[alt].decode("utf-8-sig")
    headings = [b.map[0] + 1 for b in MarkdownIt().parse(dest)
                if b.type == "heading_open" and b.tag == "h1"]
    if len(headings) != 1 or re.findall(r"\w+", dest.splitlines()[headings[0]-1].casefold()) != words:
        return []
    title = headings[0]
    entry = next(k for k in files if k.lower() == "skill.md")
    source = files[entry].decode("utf-8-sig")
    ctx = Context(source)
    origin = next((n for n, s in enumerate(ctx.lines, 1) if ("md", alt) in scan.references(s)
                   and ctx.usage(n, True)[0] == "use" and link_in_document(source, n, alt)), None)
    if not origin:
        return []
    return [point(files, entry, origin, "entry_points_to_target"),
            point(files, alt, title, "link_text_equals_document_title")]


def decide(files, items, roles, *, complete, delivery=None):
    tree = scan.tree_hash(files)
    required = validate_delivery(delivery, tree)
    require(set(roles) == {r["id"] for r in items} and all(x in ROLES for x in roles.values()),
            "invalid or missing role")
    # Any competing source of a resource defeats a package-missing inference.
    texts, unread = scan.documents(files)
    complete = complete and not unread and not any(
        p.endswith(".gitmodules") or data.startswith(b"version https://git-lfs.github.com/spec/")
        for p, data in files.items())
    conflicting = set()
    for text in texts.values():
        for line in text.splitlines():
            if flow.INPUT.search(line) or CREATE.search(line) or flow.PRODUCED.search(line):
                conflicting.update(pp.basename(link).casefold() for _, link in scan.references(line))
    results = []
    for item in items:
        role = roles[item["id"]]
        text, ev = item["text"], item["evidence"]
        evidence = [ev]
        path = item["targets"][0]
        name = pp.basename(path)
        presence = any(pp.basename(f).casefold() == name.casefold() for f in files)
        label, rule = "", "unverified_responsibility"
        if (not complete or not item["reachable"] or item["blocked"] or not item["direct"]
                or UNCERTAIN.search(text)):
            rule = "ambiguous_or_partial"
        elif any(q in files for q in item["targets"]):
            rule = "present"
        elif name.casefold() in conflicting:
            rule = "other_provider"
        elif path in required and any(alt in files for alt in required[path]):
            rule = "equivalent_present"
        elif item["alternatives"] or presence:
            corroboration = canonical_doc(files, item)
            if corroboration:
                label, rule = "T5", "R5b"
                evidence.extend(corroboration)
            else:
                rule = "identity_unproven"
        elif path in required:
            # An independent manifest declares a mandatory and exhaustive obligation.
            label, rule = "T2", "R2_manifest"
        elif explicit_obligation(item):
            label, rule = "T2", "R2_statement"
        elif role == "read" or VERB.search(text):
            rule = "review_delivery"
        elif role in ("create", "user", "optional"):
            rule = "review_" + role
        results.append(dict(id=item["id"], link=item["link"], role=role, rule=rule,
                            label=label, status="I" if label else "U", evidence=evidence,
                            review_priority=not label and rule == "review_delivery",
                            contract_digest=digest(delivery) if path in required else None))
    return results
