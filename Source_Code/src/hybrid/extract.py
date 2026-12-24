"""Extract untrusted path mentions from pre-fix packages. Never execute their contents."""
import re
import posixpath as pp
from collections import defaultdict
from auditor import path_review, scan, flow
from auditor.purpose import Context
from auditor.reporting import digest, point

ROLES = ("read", "create", "user", "optional", "other")
EXT = re.compile(r"(?i)\.[a-z0-9]{1,12}$")
VERB = re.compile(r"\b(?:see|follow|run|read|load|consult|open|include|use|invoke|refer to|python3?)\b|"
                  r"查阅|参阅|阅读|打开|调用|读取|加载|执行|运行|包含", re.I)
BLOCK = re.compile(r"\b(?:not|avoid|never|example|optional|fallback|instead|sample|alternative|"
                   r"using your own|if present|if available|if needed|unless|or)\b|"
                   r"可选|如果|禁止|无需|不要|示例|或者|备选", re.I)
CREATE = re.compile(r"\b(?:creates?|generates?|produces?|writes?|saves?|outputs?|downloads?)\b|"
                    r"生成|输出|创建|写入|保存|下载", re.I)
LOCAL = re.compile(r"^(?:references?|assets?|scripts?|templates?|docs?|prompts?|resources?|tools?)/")


def candidates(files):
    texts, unread = scan.documents(files)
    require_entry = [p for p in files if pp.basename(p).lower() == "skill.md"]
    if unread or len(require_entry) != 1 or "/" in require_entry[0]:
        raise ValueError("expected one readable Skill at the package root")
    entry = require_entry[0]
    paths = path_review.analyze(files, True, decoded=(texts, unread))["paths"]
    ctx = {p: Context(s) for p, s in texts.items() if p.lower().endswith(".md")}
    reachable, edges = {entry}, defaultdict(set)
    records = {}
    for p in paths:
        src, n, link = p["file"], p["line"], p["link"]
        lines = ctx[src].lines
        line = lines[n-1]
        if p["code_block"] or ctx[src].usage(n, True)[0] != "use":
            continue
        if p["found"]:
            edges[src].update(p["found"])
            continue
        if (not p["paths"] or not EXT.search(link) or ".." in link.split("/")
                or not LOCAL.match(link.removeprefix("./")) or len(line) > 900):
            continue
        blocked = bool(BLOCK.search(line) or flow.CONTROL.search(line)
                       or any(flow.DEMO.search(t) or BLOCK.search(t) for _, t in ctx[src].around(n)))
        targets = p["paths"]
        direct = len(targets) == 1 and len(list(scan.references(line))) == 1
        evidence = point(files, src, n, "resource_mention")
        uid = digest([evidence, link])[:24]
        records[uid] = dict(id=uid, link=link, evidence=evidence, targets=targets,
                            alternatives=p["alternatives"], relation=p["relation"], syntax=p["syntax"],
                            direct=direct, blocked=blocked, text=line.strip(),
                            before=lines[n-2].strip()[:180] if n > 1 else "")
    stack = [entry]
    while stack:
        for dest in edges[stack.pop()] - reachable:
            reachable.add(dest)
            stack.append(dest)
    for record in records.values():
        record["reachable"] = record["evidence"]["file"] in reachable
    return list(records.values())


def literal_role(item):
    line = item["text"]
    if item["blocked"]:
        return "optional"
    if flow.INPUT.search(line):
        return "user"
    if CREATE.search(line):
        return "create"
    return "read" if VERB.search(line) else "other"


def question(item):
    return {k:item[k] for k in ("link", "text", "before")}


def propose(items, classify):
    return {item["id"]:classify(question(item)) for item in items}
