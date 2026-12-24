"""SkillLens v0.6.0. Joint resource, procedure and documentation checks.
This module accepts only the current package and an execution profile.
It never takes an event description, original label, a fix or a target line.
"""

import ast
import collections
import json
import posixpath as pp
import re

from . import audit_core, flow, path_review, scan
from .purpose import Context

VERSION = "0.6.0"
FILES = re.compile(
    r"^(?:(?:required|bundled|included|supporting|package)\s+)?(?:files|resources|package contents|assets)$|^(?:随包文件|随附文件|包内文件|文件清单|资源清单|随附资源|必备文件|随包资源)$",
    re.I,
)
BUNDLE = re.compile(
    r"\b(?:bundled with (?:this|the) skill|must be bundled|shipped with (?:this|the) skill|required bundled|included in (?:this|the) package)\b|必须随包|随包提供|随包交付|随附资源|必须随附|包内自带|随技能提供",
    re.I,
)
EXEMPT = re.compile(
    r"\b(?:externally|external|optional|uploaded|user-provided|unbundled|not bundled|not included|not shipped|not supplied|not provided|not required|if available|if present|fallback|placeholder|download|example)\b|可选|不随包|外部|用户提供|用户上传|占位|下载|示例|无需|不要求",
    re.I,
)
CMD = re.compile(r"^\s*(?:\$\s*)?(?:python3?|python3\.\d+)\s+((?:\./)?[\w./-]+\.py)(?:\s|$)")
DIRECTIONS = {
    "T2": "核对交付清单和同版资源。若该项必须随附，补齐资源并用原路径回测。",
    "T4": "核对前置条件。在读取前生成目标，或在输入缺失时先暂停并明确提示。",
    "T5": "核对已定位的目标职责。确认后修正引用并复查所有重复位置。",
    "V": "仅此项约束满足，不表示整个 Skill 可用。",
    "U": "保留待核，补充所列证据后再裁决。",
}


def tokens(s):
    return {
        x.rstrip("s")
        for x in re.findall(r"[a-z][a-z0-9]{2,}", s.lower())
        if x
        not in {
            "the",
            "and",
            "for",
            "from",
            "this",
            "that",
            "into",
            "using",
            "file",
            "files",
            "document",
            "read",
            "load",
            "with",
            "should",
            "must",
            "use",
            "see",
            "before",
            "step",
            "create",
            "generate",
            "instructions",
            "reference",
            "references",
            "guide",
            "guidelines",
            "through",
            "your",
            "other",
            "included",
            "package",
            "bundled",
        }
    }


def section_info(contents):
    """Use the target's own title and description, not its filename."""
    lines = contents.splitlines()
    title = next(((i, l[2:]) for i, l in enumerate(lines[:40], 1) if l.startswith("# ")), (0, ""))
    text = " ".join(l for l in lines[:35] if not l.startswith(("#", "name:")) and "http" not in l)
    return title, tokens(text)


def infer(files, complete=False, fresh=False, model=None, **extras):
    if extras:
        raise TypeError("unsupported profile input")
    raw = model.raw if model else path_review.analyze(files, complete)
    # An unreadable document may contain a competing instruction.
    declared = bool(complete)
    complete = raw["complete"]
    roots = {pp.dirname(p) for p in files if pp.basename(p).casefold() == "skill.md"}

    def owner(p):
        d = pp.dirname(p)
        while True:
            if d in roots:
                return d
            if not d:
                return None
            d = pp.dirname(d)

    def rootpath(root, link):
        if root and link.startswith(root + "/"):
            return pp.normpath(link)
        return pp.normpath(pp.join(root, link))

    entry_names = collections.defaultdict(list)
    for name in sorted(files):
        if pp.basename(name).casefold() == "skill.md":
            entry_names[pp.dirname(name)].append(name)

    def entry(root):
        names = entry_names[root]
        return names[0] if len(names) == 1 else pp.join(root, "SKILL.md")

    def key(c):
        r = owner(c["file"])
        if c["syntax"] == "md":
            return pp.normpath(pp.join(pp.dirname(c["file"]), c["link"]))
        return rootpath(r, c["link"])

    if model:
        text, contexts, sections = model.texts, model.contexts, model.sections
    else:
        text, _ = scan.documents(files)
        contexts = {p: Context(s) for p, s in text.items() if p.lower().endswith(".md")}
        sections = {p: flow.section(s) for p, s in text.items() if p.lower().endswith(".md")}
    physical = {p: s.splitlines() for p, s in text.items()}
    by = collections.defaultdict(list)
    cited = collections.defaultdict(list)
    for c in raw["paths"]:
        root = owner(c["file"])
        t = key(c)
        if c["code_block"] and contexts[c["file"]].usage(c["line"])[0] == "excluded":
            continue
        by[root, t].append(c)
        if c["file"] == entry(root) and c["relation"] == "V" and len(c["found"]) == 1:
            info = sections.get(c["file"], {}).get(c["line"])
            line = physical[c["file"]][c["line"] - 1]
            if (info and not (flow.DEMO.search(info[1]) or EXEMPT.search(line))) or (
                not info and CMD.match(line) and contexts[c["file"]].usage(c["line"])[0] == "use"
            ):
                cited[root, c["found"][0]].append(c)
    events = []
    coverage = []
    covered = set()
    script_reads = collections.defaultdict(list)
    listed_only = {}
    # Bind literal paths in the root inventory and linear plan, including a bare filename.
    extensions = set(
        "txt md mdx rst docx pdf csv tsv xlsx xls ods json jsonl yaml yml xml toml ini cfg html htm css scss js mjs ts tsx py rb sh ps1 r sql swift java kt go rs png jpg jpeg svg gif drawio zip pptx tex tpl j2 jinja2".split()
    )
    for root in sorted(roots):
        main = entry(root)
        inventory = {}
        for i, (_, title, line) in sections.get(main, {}).items():
            if flow.DEMO.search(title):
                continue
            if not (
                FILES.fullmatch(title)
                or BUNDLE.search(line)
                or flow.INPUT.search(line)
                or flow.PRODUCED.search(line)
                or flow.READ.search(flow.clean(flow.ORDER.sub(lambda m: m[2], line)))
            ):
                continue
            for link in flow.names(line):
                if not re.fullmatch(r"(?:\./)?[\w./-]+\.[\w]+", link):
                    continue
                if pp.splitext(link)[1].casefold().lstrip(".") not in extensions:
                    continue
                t = rootpath(root, link)
                if not flow.inside(root, t) or owner(t) != root:
                    continue
                if any(c["file"] == main and c["line"] == i for c in by.get((root, t), ())):
                    continue
                near = [
                    p
                    for p in files
                    if owner(p) == root
                    and p != t
                    and (
                        scan.norm(p) == scan.norm(t)
                        or (pp.dirname(p) == pp.dirname(t) and path_review.neighbor(t, p))
                    )
                ]
                rel = (
                    "V"
                    if t in files
                    else "U"
                    if not complete or len(near) > 1
                    else "similar"
                    if near
                    else "gap"
                )
                inventory.setdefault(t, []).append(
                    dict(
                        file=main,
                        line=i,
                        relation=rel,
                        syntax="literal",
                        link=link,
                        paths=[t],
                        alternatives=sorted(near),
                        context="document_reference",
                    )
                )
        for t, items in inventory.items():
            if (
                not any(
                    flow.READ.search(
                        flow.clean(flow.ORDER.sub(lambda m: m[2], physical[main][it["line"] - 1]))
                    )
                    or BUNDLE.search(physical[main][it["line"] - 1])
                    for it in items
                )
                and (root, t) not in by
            ):
                listed_only[root, t] = items
                continue
            by[root, t].extend(items)

    def point(p, i, reason):
        return dict(file=p, line=i, reason=reason, sha256=scan.sha(files[p]))

    def emit(root, t, y, rule, ev, why, need="", candidate="", scope="package"):
        seen = set()
        loc = []
        for a in ev:
            f = (a["file"], a["line"], a["reason"])
            if f not in seen:
                loc.append(a)
                seen.add(f)
        eid = scan.sha(json.dumps([root, t, rule, loc], sort_keys=True).encode())[:16]
        events.append(
            dict(
                id=eid,
                skill=root or ".",
                target=t,
                verdict=y,
                rule=rule,
                scope=scope,
                evidence=loc,
                reason=why,
                missing=need,
                alternative=candidate,
                advice=DIRECTIONS[y],
            )
        )
        covered.add((root, t))

    # Aggregate responsibility independently of order. Neither a later inventory
    # item nor a script can be masked by an earlier successful plan.
    roles = model.roles if model else collections.defaultdict(lambda: collections.defaultdict(list))
    timelines = collections.defaultdict(list)
    for root in sorted(roots):
        main = entry(root)
        if main not in text:
            coverage.append([main, "entry_not_bound"])
            continue
        for n, (_, title, line) in sections[main].items():
            if flow.DEMO.search(title) or flow.CONTROL.search(line):
                continue
            links = flow.names(line)
            if not links:
                links = [p for _, p in scan.references(line)]
            if len(links) != 1:
                continue
            target = rootpath(root, links[0])
            if not flow.inside(root, target) or owner(target) != root:
                continue
            sources = roles[root, target]
            listed = FILES.fullmatch(title) and re.match(r"^\s*(?:[-*+]|\d+[.)、])\s*", line)
            if (listed or BUNDLE.search(line)) and not re.search(
                r"不随包|不要求|无需|可选|外部|占位|示例|下载|\b(?:not|optional|example|external|placeholder)\b",
                line,
                re.I,
            ):
                sources["bundle"].append(point(main, n, "inventory" if listed else "bundle"))
            if not flow.ORDER.match(line) and flow.INPUT.search(line):
                sources["user"].append(point(main, n, "user"))
            if not flow.ORDER.match(line) and flow.PRODUCED.search(line):
                sources["generated"].append(point(main, n, "generated"))

        extracted, skipped = flow.ordered(text[main])
        if skipped:
            coverage.append([main, skipped])
        for path, seq in extracted:
            target = rootpath(root, path)
            if not flow.inside(root, target) or owner(target) != root:
                continue
            timelines[root, target].append((seq, main, "numbered_plan", []))

        commands = {}
        title = ""
        for i, line in enumerate(physical[main], 1):
            if i in sections[main]:
                title = sections[main][i][1]
            cmd = CMD.match(line)
            if not cmd or re.search(r"[;&|<>]", line):
                continue
            if (
                contexts[main].usage(i)[0] != "use"
                or flow.DEMO.search(title)
                or re.search(r"\b(?:example|optional|sample)\b", line, re.I)
            ):
                continue
            script = rootpath(root, cmd[1])
            if script in text and owner(script) == root:
                commands.setdefault(script, i)
        for script, i in commands.items():
            try:
                ops = flow.script_ops(text[script], script, model.parse(script) if model else None)
            except (flow.Unsupported, SyntaxError, ValueError, RecursionError, MemoryError):
                coverage.append([script, "python_outside_linear_subset"])
                continue
            for target, seq in sorted(ops.items()):
                if not flow.inside(root, target) or owner(target) != root:
                    continue
                extra = [point(main, i, "entry_command")]
                if all(action == "read" for _, action in seq):
                    by[root, target].extend(listed_only.pop((root, target), []))
                    script_reads[root, target].extend(
                        extra + [point(script, n, "pathlib_read") for n, _ in seq]
                    )
                timelines[root, target].append((seq, script, "python_straight_line", extra))

    for (root, t), tracks in sorted(timelines.items()):
        sources = roles[root, t]
        for seq, src, _, extra in tracks:
            for i, op in seq:
                if op in ("write", "generated", "user"):
                    sources["user" if op == "user" else "generated"].append(point(src, i, op))
        reads = [track for track in tracks if any(op == "read" for _, op in track[0])]
        if not reads:
            continue
        source_points = [e for group in sources.values() for e in group]
        facts = source_points + [
            e for seq, src, _, extra in tracks for e in extra + [point(src, i, op) for i, op in seq]
        ]
        if len(sources) > 1:
            rule = "bundle_conflict" if "bundle" in sources else "responsibility_conflict"
            emit(
                root,
                t,
                "U",
                rule,
                facts,
                "同一路径有多个提供来源，无法确认初始责任。",
                "核对清单、上传要求和生成步骤对应的对象。",
            )
            continue
        if not sources or "bundle" in sources:
            continue
        if len(tracks) > 1 or ("user" in sources and reads[0][2] != "numbered_plan"):
            emit(
                root,
                t,
                "U",
                "separate_timelines",
                facts,
                "读取和提供责任跨越多个流程，顺序尚未绑定。",
                "需要同一执行路径的轨迹。",
            )
            continue
        seq, src, profile, _ = reads[0]
        first = min(i for i, op in seq if op == "read")
        before = [op for i, op in seq if i < first]
        guards = [op for op in before if op in ("guard", "guard_unknown", "bypass")]
        if (first, "bypass") in seq:
            guards.append("bypass")
        if "user" in sources:
            if guards == ["guard"]:
                emit(
                    root,
                    t,
                    "V",
                    "guard_before_read",
                    facts,
                    "缺失分支明确要求在读取前停止并提醒用户。",
                    scope=profile,
                )
            elif guards and guards != ["bypass"]:
                emit(
                    root,
                    t,
                    "U",
                    "guard_unresolved",
                    facts,
                    "检查的条件、否定范围或后续动作不明确。",
                    "明确缺失分支是否会停止并提示。",
                    scope=profile,
                )
            elif not complete:
                emit(
                    root,
                    t,
                    "U",
                    "partial_plan",
                    facts,
                    "不完整输入无法排除其他检查。",
                    "完整交付范围。",
                    scope=profile,
                )
            elif guards:
                emit(
                    root,
                    t,
                    "T4",
                    "guard_bypassed",
                    facts,
                    "缺失时明确绕过暂停提示，后续步骤仍要求读取。",
                    scope="input_absent",
                )
            else:
                emit(
                    root,
                    t,
                    "T4",
                    "missing_guard",
                    facts,
                    "用户未上传时，顺序计划未在首次读取前安排暂停和提示。",
                    scope="input_absent",
                )
        elif "write" in before:
            emit(
                root,
                t,
                "V",
                "write_precedes_read",
                facts,
                "同一条顺序路径先写后读。仅检查操作次序。",
                scope=profile,
            )
        elif not complete or not fresh or t in files:
            emit(
                root,
                t,
                "U",
                "initial_state",
                facts,
                "不能排除已有或外部生成的输入。",
                "完整文件树、无先前产物的初始条件。",
                scope=profile,
            )
        elif guards:
            emit(
                root,
                t,
                "U",
                "guarded_generation",
                facts,
                "流程中存在条件检查。",
                "需分支轨迹。",
                scope=profile,
            )
        else:
            emit(
                root,
                t,
                "T4",
                "read_before_production",
                facts,
                "在干净起点上首次读取早于生成，或缺少承诺的生成步骤。",
                scope=profile,
            )

    # A single stale entry link can be checked when the document itself declares
    # both its logical name and exactly the independently visible usage summary.
    declared_docs = collections.defaultdict(list)
    if complete:
        for path, content in sorted(text.items()):
            if not path.lower().endswith(".md") or pp.basename(path).lower() == "skill.md":
                continue
            if not content.startswith("---") or owner(path) is None:
                continue
            try:
                meta, _, errors, _ = audit_core.frontmatter(content)
            except (OverflowError, RecursionError):
                continue
            if (
                errors
                or not isinstance(meta.get("name"), str)
                or not isinstance(meta.get("description"), str)
            ):
                continue
            heading = re.search(r"(?m)^name\s*:", content)
            desc = re.search(r"(?m)^description\s*:", content)
            if heading and desc:
                declared_docs[pp.dirname(path), meta["name"].strip().casefold()].append(
                    (
                        path,
                        meta["description"],
                        content[: heading.start()].count("\n") + 1,
                        content[: desc.start()].count("\n") + 1,
                    )
                )

    def summary_words(s):
        return re.findall(r"\w+", s.casefold())

    def metadata_identity(root, t, refs):
        if not complete or t in files or path_review.suffix(t) != ".md":
            return {}
        candidates = declared_docs.get((pp.dirname(t), path_review.stem(t)), [])
        if len(candidates) != 1:
            return {}
        dst, description, name_line, desc_line = candidates[0]
        terms = summary_words(description)
        if (
            len(terms) < 3
            or len(set(terms) - set(summary_words(path_review.stem(t)))) < 2
            or any(p != dst for r in refs for p in r["alternatives"])
        ):
            return {}
        anchors = []
        for c in refs:
            if c["file"] != entry(root) or c["syntax"] != "md" or c["code_block"]:
                continue
            original = physical[c["file"]][c["line"] - 1]
            if len(scan.LINK.findall(original)) != 1 or EXEMPT.search(original):
                continue
            if summary_words(scan.LINK.sub("", original)) == terms:
                anchors.append(point(c["file"], c["line"], "entry_summary_matches_description"))
        if not anchors:
            return {}
        return {
            dst: anchors
            + [
                point(dst, name_line, "declared_logical_name"),
                point(dst, desc_line, "declared_description"),
            ]
        }

    # Cross-check two independent objects. Name similarity is only a retrieval aid.
    def identities(root, t, refs):
        hits = {}
        if not complete or t in files:
            return hits
        for (r, physical_path), links in cited.items():
            if r != root or pp.dirname(physical_path) != pp.dirname(t) or physical_path == t:
                continue
            if physical_path not in text or path_review.suffix(t) != path_review.suffix(
                physical_path
            ):
                continue
            content = text[physical_path]
            for c in refs:
                if c["file"] == physical_path or c["file"] == entry(root):
                    continue
                orig = physical[c["file"]][c["line"] - 1]
                if EXEMPT.search(orig) or c["context"] == "possible_output":
                    continue
                si = sections[c["file"]].get(c["line"])
                if si and flow.DEMO.search(si[1]):
                    continue
                if not si and not CMD.match(orig):
                    continue
                if not re.search(
                    r"\b(?:using|use|read|load|run|invoke|python3?|open|see|consult|follow)\b|读取|参照|使用|运行|查看",
                    orig,
                    re.I,
                ):
                    continue
                anchor = None
                if t.endswith(".py") and physical_path in c["alternatives"]:
                    try:
                        module = ast.parse(content)
                    except (SyntaxError, ValueError, RecursionError, MemoryError):
                        continue
                    doc = ast.get_docstring(module, clean=False)
                    if not doc or len(module.body) < 2:
                        continue
                    for j, l in enumerate(doc.splitlines()):
                        cmd = CMD.match(l)
                        if cmd and pp.basename(cmd[1]) == pp.basename(t):
                            anchor = point(
                                physical_path,
                                module.body[0].lineno + j,
                                "module_usage_matches_missing_name",
                            )
                            break
                if t.endswith(".md") and si:
                    (n, title), description = section_info(content)
                    concepts = tokens(path_review.stem(t))
                    ctx = tokens(orig.replace(c["link"], ""))
                    overlap = (ctx & description) - concepts
                    if concepts and concepts <= tokens(title) and len(overlap) >= 2:
                        anchor = point(
                            physical_path, n, "title_and_context:" + ",".join(sorted(overlap))
                        )
                if anchor:
                    hits[physical_path] = [
                        point(entry(root), links[0]["line"], "entry_points_to_existing_target"),
                        anchor,
                        point(c["file"], c["line"], "contradicting_reference"),
                    ]
        return hits

    for (root, t), refs in sorted(by.items()):
        if (root, t) in covered:
            continue
        problems = [c for c in refs if c["relation"] != "V"]
        main = entry(root)
        observations = list(script_reads[root, t])
        markers = {"read"} if observations else set()
        for c in refs:
            line = physical[c["file"]][c["line"] - 1]
            observations.append(point(c["file"], c["line"], c["relation"]))
            info = sections[c["file"]].get(c["line"])
            if c["context"] == "possible_output":
                markers.add("output")
            if not info:
                continue
            _, title, _ = info
            if flow.DEMO.search(title) or EXEMPT.search(line) or flow.CONTROL.search(line):
                markers.add("ambiguous")
                continue
            if flow.INPUT.search(line) or flow.PRODUCED.search(line):
                markers.add("other_source")
            if c["file"] != main:
                continue
            if FILES.fullmatch(title) and re.match(r"^\s*[-*+]\s+", line):
                markers.add("inventory")
            if BUNDLE.search(line) and len(flow.names(line)) == 1:
                markers.add("bundle")
            normalized = flow.clean(flow.ORDER.sub(lambda m: m[2], line))
            if flow.READ.search(normalized) and len(flow.names(line)) == 1:
                if re.search(r"\b(?:if|unless|when|after)\b|如果|仅当|若|之后", line, re.I):
                    markers.add("ambiguous")
                else:
                    markers.add("read")
            if flow.WRITE.search(normalized):
                markers.add("other_source")
        sources = roles[root, t]
        if len(sources) > 1:
            rule = "bundle_conflict" if "bundle" in sources else "responsibility_conflict"
            emit(
                root,
                t,
                "U",
                rule,
                observations + [e for items in sources.values() for e in items],
                "同一目标有多种提供责任。",
                "确定实际初始来源。",
            )
            continue
        packaged = "read" in markers and (
            "bundle" in sources or bool({"inventory", "bundle"} & markers)
        )
        conflicting = bool({"ambiguous", "output", "other_source"} & markers)
        if not problems:
            if packaged and not conflicting and t in files:
                emit(
                    root,
                    t,
                    "V",
                    "bundled_path_present",
                    observations,
                    "已声明的随附路径可达，未验证目标内容。",
                )
            continue
        if (
            not complete
            or not all(c["paths"] for c in problems)
            or main not in text
            or owner(t) != root
            or not flow.inside(root, t)
        ):
            emit(
                root,
                t,
                "U",
                "unbound",
                observations,
                "目录、所属 Skill 或路径基准不足。",
                "同版完整包和路径边界。",
            )
            continue
        if any(c["relation"] == "V" for c in refs) or conflicting:
            emit(
                root,
                t,
                "U",
                "context",
                observations,
                "存在输出、外部输入、示例、可选项或不同基准。",
                "确认前置条件与资源责任。",
            )
            continue
        hits = identities(root, t, problems)
        exact = metadata_identity(root, t, problems)
        hits.update(exact)
        if len(hits) == 1 and not packaged:
            dst, anchors = next(iter(hits.items()))
            if dst in exact:
                emit(
                    root,
                    t,
                    "T5",
                    "metadata_identity",
                    anchors + observations,
                    "链接路径已失效。同目录唯一文档声明了原名称，用途说明也与入口逐词一致。",
                    "",
                    dst,
                )
            else:
                emit(
                    root,
                    t,
                    "T5",
                    "cross_document_identity",
                    anchors + observations,
                    "同一版入口指向实际目标。目标内部的用法或标题及内容与失效引用相符。",
                    "",
                    dst,
                )
        elif hits or any(c["alternatives"] for c in problems):
            emit(
                root,
                t,
                "U",
                "identity_unproven",
                observations,
                "存在其他候选，身份尚不能唯一确认。",
                "同版内容身份与适用分支。",
            )
        elif packaged and t not in files and all(c["relation"] == "gap" for c in problems):
            emit(
                root,
                t,
                "T2",
                "required_and_absent",
                observations,
                "入口或其绑定脚本要求读取固定路径，且有清单或随附声明。同版完整包中无目标和已识别替代。",
                scope="fixed_path_as_declared",
            )
        else:
            emit(
                root,
                t,
                "U",
                "obligation_unproven",
                observations,
                "发现路径线索，未建立随附责任或指向身份。",
                "明确同版清单、生成者或目标身份。",
            )
    # Report exactly matched path observations separately. Absence of a flagged event is not a pass.
    return dict(
        version=VERSION,
        tree_digest=raw["tree_digest"],
        declared_complete=declared,
        complete=complete,
        fresh=fresh,
        files=len(files),
        markdown=raw["markdown"],
        unread=raw["unread"],
        other_checks=raw["other_checks"],
        skipped=coverage,
        path_counts=dict(
            collections.Counter(c["relation"] for group in by.values() for c in group)
        ),
        counts=dict(collections.Counter(r["verdict"] for r in events)),
        events=events,
    )
