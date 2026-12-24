"""Opt-in checks on a complete single Skill. No labels, repository IDs or history."""
import posixpath as pp
import re
from collections import defaultdict

import yaml

from auditor import audit_core, path_review, scan
from auditor.purpose import Context
from auditor.reporting import digest, point


def finding(files, category, rule, target, path, line, reason, profile):
    anchor = point(files, path, line, rule)
    return dict(category=category, rule=rule, target=target, reason=reason, profile=profile,
                evidence=anchor, id=digest([category, rule, target, anchor])[:24])


def valid_name(name):
    return (1 <= len(name) <= 64 and not name.startswith("-") and not name.endswith("-")
            and "--" not in name and all(c == "-" or c.islower() or c.isdecimal() for c in name))


def headers(files, entry, directory):
    """Evaluate the declared Agent Skills format profile, not universal host behavior."""
    text = files[entry].decode("utf-8-sig")
    meta, _, errors, _ = audit_core.frontmatter(text)
    if errors:
        return  # Do not second-guess invalid or ambiguous YAML.
    lines = text.splitlines()
    end = next(i for i in range(1, len(lines)) if lines[i].strip() == "---")
    node = yaml.compose("\n".join(lines[1:end]), Loader=yaml.SafeLoader)
    positions = {key.value: key.start_mark.line + 2 for key, _ in node.value}

    def problem(key, rule, reason, profile="format"):
        return finding(files, "T1", rule, key, entry, positions[key], reason, profile)

    name = meta["name"]
    if not valid_name(name):
        yield problem("name", "name_syntax", "名称不满足长度、字符或连字符约束。")
    if directory and name != directory:
        yield problem("name", "name_directory", "声明名称不同于原始发布目录名。", "directory")
    if len(meta["description"]) > 1024:
        yield problem("description", "description_length", "描述超过 1024 个字符。")
    if "compatibility" in meta:
        value = meta["compatibility"]
        if not isinstance(value, str) or len(value) > 500:
            yield problem("compatibility", "compatibility_format", "兼容性声明应为最多 500 字符的字符串。")


# Only explicit in-package references. Existence of a local link alone is insufficient.
LOCAL = re.compile(r"^(?:\./)?(?:references|assets|scripts)/[\w./-]+\.[\w-]+$")
DIRECTIVE = re.compile(
    r"(?:\b(?:see|read|consult|load|refer to|must include|must use)\b|详见|参阅|读取|必须加载|必须包含)"
    r"\s*(?:the\s+)?[\x60*_ ]*(?:\[[^\]]+\]\()?$", re.I)
EXEMPT = re.compile(
    r"\b(?:not|never|avoid|don't|do not|or|optional|example[s]?|sample[s]?|template placeholders?|"
    r"output|generate[ds]?|create[ds]?|write|save|download|fallback|instead|external|"
    r"upload\w*|user[- ]provided|if (?:present|available|exists)|when available)\b|"
    r"可选|反例|示例|不必|不要|无需|禁止|用户提供|上传|输出|生成|下载|替代|若存在|或者", re.I)
GENERATED = re.compile(r"\b(?:create|generate|write|output|download|save|upload)\w*\b|用户提供|生成|写入|上传|下载", re.I)


def companions(files, entry):
    """A review channel for installations that ship explicitly cited companion files."""
    texts, unread = scan.documents(files)
    if unread:
        return
    paths = path_review.analyze(files, True, decoded=(texts, unread))["paths"]
    contexts = {p: Context(text) for p, text in texts.items() if p.lower().endswith(".md")}
    outgoing = defaultdict(set)
    blocked = set()
    candidates = []
    for item in paths:
        src, n, link = item["file"], item["line"], item["link"]
        ctx = contexts[src]
        line = ctx.lines[n - 1]
        if GENERATED.search(line) or item["context"] == "possible_output":
            blocked.update(item["paths"])
        if item["code_block"] or ctx.usage(n, True)[0] != "use":
            continue
        if EXEMPT.search(line) or any(EXEMPT.search(t) for _, t in ctx.around(n)):
            continue
        if item["found"]:
            outgoing[src].update(item["found"])
            continue
        if (item["relation"] != "gap" or not LOCAL.fullmatch(link)
                or ".." in link.split("/")):
            continue
        if any(pp.basename(p).casefold() == pp.basename(link).casefold() for p in files):
            continue
        if not DIRECTIVE.search(line.partition(link)[0]):
            continue
        candidates.append(item)
    reachable = {entry}
    todo = [entry]
    while todo:
        for dest in outgoing[todo.pop()] - reachable:
            reachable.add(dest)
            todo.append(dest)
    for item in candidates:
        if item["file"] not in reachable or blocked.intersection(item["paths"]):
            continue
        yield finding(files, "T2", "missing_companion", item["link"], item["file"],
                      item["line"], "文档明确指向包内文件，现有快照没有对应文件。需确认交付义务。",
                      "companion_review")


def inspect(files, directory=None, *, complete):
    entries = [p for p in files if pp.basename(p).casefold() == "skill.md"]
    if len(entries) != 1 or "/" in entries[0]:
        raise ValueError("expected one root Skill")
    entry = entries[0]
    items = list(headers(files, entry, directory))
    if complete:
        items.extend(companions(files, entry))
    return list({item["id"]: item for item in items}.values())
