"""SkillLens v0.6.0. Read a package as data. Optional observations are bound to its tree."""

import argparse
import json
import zipfile
from pathlib import Path

from auditor import contracts, handoff, evidence, inspections, joint, plans, scan
from auditor.inspections import POLICIES
from auditor.reporting import CLASSES as CLASSES
from auditor.reporting import assemble, atom, digest, from_joint, point
from auditor.reporting import stats as stats
from auditor.reporting import validate_events as validate_events

VERSION = "0.6.0"


def check_frontmatter(files, require_utf8=False):
    return list(inspections.frontmatter(files, scan.scan(files)["checks"], require_utf8))


def check_cli_contract(files):
    return inspections.cli(files, scan.documents(files)[0])[0]


def check_authorization(files, policy):
    return list(inspections.authorization(files, scan.documents(files)[0], policy))


def analyze(
    files,
    skips=None,
    complete=True,
    fresh=True,
    policy=None,
    *,
    discovery=None,
    require_utf8=False,
    context=None,
    standard=None,
):
    """Assume a complete package and a clean first use by default. Never accept expected labels."""
    standard = evidence.standards(standard)
    if (policy and standard.get("tools", policy) != policy) or (
        discovery and standard.get("entry_name", discovery) != discovery
    ):
        raise ValueError("命令行与预配置规则冲突")
    policy = policy or standard.get("tools")
    discovery = discovery or standard.get("entry_name")
    require_utf8 = require_utf8 or standard.get("utf8", False)
    if policy is not None and policy not in POLICIES:
        raise ValueError("unknown tool policy")
    if discovery not in (None, "exact", "casefold"):
        raise ValueError("unknown discovery convention")
    skips = list(skips or [])
    model = evidence.Model(files, complete and not skips, fresh, standard)
    texts, unread = model.texts, model.unread
    j = joint.infer(files, complete and not skips, fresh, model=model)
    if j["complete"] != bool(complete and not skips and not unread) or unread != j["unread"]:
        raise ValueError("scan scope mismatch")
    profile = dict(
        standard_digest=digest(standard),
        declared_complete=bool(complete),
        complete=j["complete"],
        fresh=bool(fresh),
        policy=policy,
        discovery=discovery,
        require_utf8=bool(require_utf8),
        context_digest=digest(context) if context is not None else None,
    )
    rows = [from_joint(e) for e in j["events"]]
    rows.extend(inspections.frontmatter(files, j["other_checks"], require_utf8))
    rows.extend(inspections.discovery(files, j["complete"], discovery))
    calls, index = inspections.cli(files, texts, model)
    model.register_inputs(calls)
    rows.extend(calls)
    rows.extend(inspections.authorization(files, texts, policy))
    rows.extend(inspections.facts(files, texts, model))
    for entry in model.entries:
        if entry not in texts:
            continue
        lines = list(contracts.text_lines(model, entry))
        rows.extend(contracts.header(model, entry))
        rows.extend(contracts.dependencies(model, entry, rows))
        rows.extend(contracts.claims(model, entry, lines))
        rows.extend(handoff.review(model, entry))
        rows.extend(contracts.output_headers(model, entry))
        rows.extend(contracts.api(model, entry))
        rows.extend(contracts.triggers(model, entry, lines))
        extra = plans.review(model, entry)
        for item in extra:
            if item["rule"] == "available_before_use":
                rows[:] = [
                    r
                    for r in rows
                    if not (
                        r["target"] == item["target"]
                        and r["rule"] in ("context", "obligation_unproven", "unbound")
                        and all(ev["file"] == entry for ev in r["evidence"])
                    )
                ]
        rows.extend(extra)
    j["skipped"] = [r for r in j["skipped"] if r[0] not in model.covered_plans]
    for path, why in j["skipped"]:
        if path not in files:
            continue
        rows.append(
            atom(
                path.rpartition("/")[0],
                path,
                "T4",
                "SKIP",
                "plan_extraction",
                "static_plan",
                [point(files, path, 1, "plan_source")],
                "无法完整提取单一顺序计划。",
                "核对执行路径。",
                detail=why,
            )
        )
    if context is not None:
        from auditor.observations import integrate

        integrate(files, texts, j, context, index, rows)
        # A matching complete external capability can resolve an absent local contract.
        for ext in [r for r in rows if r["rule"] == "declared_capability" and r["verdict"] != "U"]:
            for local in rows[:]:
                if (
                    local["rule"] == "format_claim"
                    and local["target"] == ext["target"]
                    and local["location"] == ext["location"]
                ):
                    if local["verdict"] == "U":
                        rows.remove(local)
                    elif local["verdict"] != ext["verdict"]:
                        for conflict in (local, ext):
                            conflict.update(
                                verdict="U",
                                gate_reason="conflict",
                                reason="功能清单与实现证据冲突。",
                                missing="确认适用的实现及版本。",
                            )
    report = assemble(rows, j["tree_digest"], digest(profile))
    model.nodes[model.spec]["profile"] = profile
    model.attach(report)
    checks = {
        "T1": "frontmatter" + ("+utf8_required" if require_utf8 else ""),
        "T2": "bundle_obligation+nested_includes",
        "T3": "cli_contract+task_mode+function_signature+http_method",
        "T4": "linear_plan+path_conditions",
        "T5": "resource_identity+calendar+http+implementation",
        "T6": "trigger_scope+discovery:" + (discovery or "candidates_only"),
        "T7": "static_protection+tools:" + (policy or "skipped_no_policy"),
    }
    for category, scopes in {
        "T4": ["observed_order"],
        "T5": ["capability"],
        "T6": ["route_replay"],
        "T7": ["observed_action"],
    }.items():
        for scope in scopes:
            if any(x["scope"] == scope for x in rows):
                checks[category] += "+" + scope
    return dict(
        version=VERSION,
        tree_digest=j["tree_digest"],
        **profile,
        files=j["files"],
        readable=not unread,
        unread=unread,
        excluded=skips,
        skipped=j["skipped"],
        checks=checks,
        other_checks=j["other_checks"],
        path_counts=j["path_counts"],
        **report,
    )


def run(source, complete=True, fresh=True, policy=None, **options):
    files, skips = scan.read(source)
    return analyze(files, skips, complete, fresh, policy, **options)


def unique_keys(items):
    if len(dict(items)) != len(items):
        raise ValueError("duplicate context key")
    return dict(items)


def main():
    ap = argparse.ArgumentParser(description="SkillLens v0.6.0 只读静态检查")
    ap.add_argument("source", help="Skill 目录、ZIP 或单篇 Markdown")
    ap.add_argument("--complete", action="store_true", default=True, help="默认按完整发布包审核")
    ap.add_argument("--partial", action="store_false", dest="complete", help="只提供了部分文件")
    ap.add_argument("--standard", type=Path, help="预先配置的独立规则 JSON")
    ap.add_argument("--fresh", action="store_true", default=True, help="默认按首次使用检查")
    ap.add_argument("--existing", action="store_false", dest="fresh", help="不能排除既有产物")
    ap.add_argument("--policy", choices=sorted(POLICIES), help="allowed-tools 预授权策略")
    ap.add_argument("--discovery", choices=["exact", "casefold"], help="宿主如何识别入口名")
    ap.add_argument("--require-utf8", action="store_true", help="宿主明确要求 UTF-8")
    ap.add_argument("--context", type=Path, help="独立契约或宿主轨迹 JSON，须绑定本次目录摘要")
    ap.add_argument("--summary", action="store_true", help="只输出统计")
    ap.add_argument("--plain", action="store_true", help="用中文列出问题和原因")
    a = ap.parse_args()
    try:
        context = (
            json.loads(a.context.read_text(encoding="utf-8-sig"), object_pairs_hook=unique_keys)
            if a.context
            else None
        )
        if a.context and not isinstance(context, dict):
            raise ValueError("context must be a JSON object")
        standard = (
            json.loads(a.standard.read_text(encoding="utf-8-sig"), object_pairs_hook=unique_keys)
            if a.standard
            else None
        )
        result = run(
            a.source,
            a.complete,
            a.fresh,
            a.policy,
            discovery=a.discovery,
            require_utf8=a.require_utf8,
            context=context,
            standard=standard,
        )
    except (ValueError, OSError, zipfile.BadZipFile) as exc:
        ap.error(str(exc))
    if a.plain:
        from auditor.plain import render

        print(render(result, a.summary))
        return
    if a.summary:
        result = {
            k: v
            for k, v in result.items()
            if k
            not in (
                "evidence_model",
                "events",
                "action_events",
                "omitted",
                "skipped",
                "other_checks",
                "unread",
                "excluded",
            )
        }
    print(json.dumps(result, ensure_ascii=False, indent=1, allow_nan=False))


if __name__ == "__main__":
    main()
