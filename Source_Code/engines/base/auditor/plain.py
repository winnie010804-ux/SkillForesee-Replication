"""Short Chinese explanations for readers who do not need the JSON records."""

from collections import Counter

MESSAGES = {
    "guard_bypassed": "用户没上传文件，说明却让程序继续读。应先停下并提醒用户上传。",
    "missing_guard": "没写清楚用户忘了上传时怎么办。请在读取前加上检查、暂停和提醒。",
    "guard_unresolved": "看不出文件没上传时到底会不会停下并提醒用户。",
    "read_before_production": "按这里的顺序，程序要读的文件还没生成。请把生成步骤放到前面。",
    "guarded_generation": "有些步骤要看条件才能执行，还不能确定读取前文件是否已生成。",
    "responsibility_conflict": "一处说由用户上传，另一处说由程序生成。需要确认最初由谁提供。",
    "bundle_conflict": "一处说文件跟着包一起交付，另一处却说由用户上传或运行时生成。请统一说法。",
    "required_and_absent": "清单和读取步骤都要用这个文件，但提交的完整目录里没有。请补上或改正路径。",
    "cross_document_identity": "说明里的路径找不到，其他文件提供了可能的新位置。",
    "metadata_identity": "原链接打不开。另一个文件写的名称和用途都对得上，请核对链接。",
    "identity_unproven": "找到了名字相近的文件，内容还不足以证明就是要找的那份。",
    "obligation_unproven": "找不到这个路径，也没写清楚文件应该跟包交付、由用户上传，还是运行时生成。",
    "unbound": "目录可能不全，或路径起点不清楚。现在不能断定缺文件。",
    "initial_state": "不清楚运行前是否已有这份文件，无法判断读取顺序。",
    "context": "这可能只是例子、输出文件或可选项。需要确认是否真的要用。",
    "operation_permission": "记录显示，这个操作发生时没有得到所需的许可。",
    "approval_order": "流程要求先征得同意，记录显示执行时还没获准。",
    "declared_capability": "说明称支持这项功能，提供的完整功能清单中却没有。",
    "selection": "同样的请求选错了工具。只改说明后，重复测试都选对了。",
}
SKIPS = {
    "multiple_numbered_sections": "有多段编号步骤，未能把全部步骤排成一个顺序。",
    "other_preconditions_or_steps": "还有另外的条件或步骤，没法检查整个流程。",
    "unbound_ordered_list": "这段编号列表未明确写成操作步骤。",
    "python_outside_linear_subset": "脚本中有无法只靠阅读就确定顺序的写法。",
    "unavailable_script": "缺少相应脚本，没法核对命令写法。",
    "missing_policy": "没提供允许使用哪些工具的规定，未检查这一项。",
    "entry_not_bound": "入口文件不可读或不明确，没法检查里面的步骤。",
}


def explain(row):
    state, rule = row["verdict"], row["rule"]
    if state == "NA":
        return {"cli_contract": "说明明确说这是反例，不用执行。"}.get(rule, row["reason"])
    if state == "SKIP":
        return SKIPS.get(row["gate_detail"], row["reason"])
    if state == "U":
        if rule in ("selection", "declared_capability", "operation_permission", "approval_order"):
            return row["reason"]
        if rule == "cli_contract":
            return "命令用途或写法不明确，没法确认脚本是否接受。"
        if rule == "entry_discovery":
            return "入口文件名有大小写差异。需要知道使用它的软件是否区分大小写。"
    if rule == "task_mode" and state == "T3":
        return row["reason"].replace(" preview", "预览（preview）").replace(" edit", "编辑（edit）")
    if rule == "operation_permission" and state == "T7":
        subject = row["subject"]
        op = {"write": "写入", "archive": "归档", "edit": "编辑", "delete": "删除"}.get(
            subject["op"], subject["op"]
        )
        return f"记录显示，{op} {subject['object']} 时没有得到所需的许可。"
    if rule == "cli_contract" and state == "T3":
        detail = row["gate_detail"]
        field = detail.partition(":")[2]
        if field:
            return "请核对 " + field + "。脚本不接受这个选项或给出的值。"
        return "这条命令缺了脚本要求填写的内容。"
    if rule == "authorization" and state == "T7":
        return "按指定的只读要求，这里不应预先允许写入或编辑。单看声明无法证明发生过修改。"
    if rule == "frontmatter_check" and state == "T1":
        return row["reason"].replace("frontmatter", "开头的说明")
    if rule == "entry_discovery" and state == "T6":
        return "使用它的软件要求文件名严格写成 SKILL.md，请核对大小写。"
    return MESSAGES.get(rule, row["reason"])


def render(report, summary=False):
    rows = report["events"] + report["omitted"]
    info = report["stats"]
    count = report["action_stats"]["N_7"]
    findings = info["n_I"]
    out = [f"读入 {report['files']} 个文件。共发现 {findings} 项问题，涉及 {count} 处。"]
    if "issue_counts" in report:
        levels = report["issue_counts"]
        out.append(
            f"从文件直接确认 {levels['static_failure']} 项，特定条件下有风险 {levels['conditional_risk']} 项。未执行被审查的代码。"
        )
        if levels["supplied_observation"]:
            out.append(f"另有 {levels['supplied_observation']} 项来自外部记录。")
    if report.get("context_digest"):
        out.append("以下结果用到了另行提供的记录，程序没有亲自执行文件中的命令。")
    notes = [
        f"{n} 项{title}"
        for n, title in [
            (info["all_U"], "还不能确定"),
            (info["n_skipped"], "未检查"),
            (info["n_NA"], "不适用"),
        ]
        if n
    ]
    if notes:
        out.append("，".join(notes) + "。")
    if not report["complete"]:
        out.append("没有确认目录完整，不能仅凭文件找不到就断定缺失。")
    if not any(r["rule"] == "frontmatter_check" for r in rows):
        out.append("没有找到可识别的入口文件，无法判断这个包能否使用。")
    if not count:
        out.append("没查出问题，也可能是材料不够或写法超出了检查范围。")
    if "coverage" in report:
        names = ["格式", "资源", "接口", "流程", "说明", "触发", "权限"]
        empty = [
            n for n, states in zip(names, report["coverage"].values()) if states == ["NO_CANDIDATE"]
        ]
        if empty:
            out.append("没有提取到可检查内容的类别包括" + "、".join(empty) + "。这些类别不算通过。")
    if summary:
        return "\n".join(out)
    for title, states in [
        ("发现的问题", {"T1", "T2", "T3", "T4", "T5", "T6", "T7"}),
        ("还不能确定", {"U"}),
        ("明确排除的例子", {"NA"}),
    ]:
        groups = {}
        for r in rows:
            if r["verdict"] in states:
                groups.setdefault(r["event_id"], []).append(r)
        if groups:
            out.extend(["", title])
        for group in groups.values():
            first = group[0]
            loc = first["location"]
            target = "　" + first["target"] if loc["file"] != first["target"] else ""
            out.append(f"  {loc['file']} 第 {loc['line']} 行{target}")
            for r in sorted(group, key=lambda x: x["category"]):
                prefix = "条件风险　" if r.get("evidence_level") == "conditional_risk" else ""
                out.append("    " + prefix + explain(r))
                if states & {"T1", "T2", "T3", "T4", "T5", "T6", "T7"} and len(r["evidence"]) > 1:
                    out.append(
                        "    依据　"
                        + "、".join(
                            dict.fromkeys(f"{z['file']} 第 {z['line']} 行" for z in r["evidence"])
                        )
                    )
                if r.get("witness"):
                    nodes = {x["id"]: x for x in report["evidence_model"]["nodes"]}
                    branch = [
                        "第 "
                        + str(nodes[x["condition"]]["source"]["line"])
                        + " 行条件"
                        + ("成立" if x["taken"] else "不成立")
                        for x in r["witness"]
                    ]
                    out.append("    例如，" + "，".join(branch) + "。")
                if len(r.get("accepted_resources", [])) > 1:
                    out.append("    可选文件　" + " 或 ".join(r["accepted_resources"]))
                if r["alternative"]:
                    out.append("    可能的位置是 " + r["alternative"])
    skips = Counter(explain(r) for r in rows if r["verdict"] == "SKIP")
    if skips:
        out.extend(["", "未检查的原因"])
        out.extend(f"  {n} 项　{why}" for why, n in skips.items())
        for r in rows:
            if r["gate_detail"] == "unavailable_script":
                out.append(
                    f"    {r['location']['file']} 第 {r['location']['line']} 行　{r['target']}"
                )
    return "\n".join(out)
