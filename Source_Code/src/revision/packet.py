"""Build and verify the only material available to either reader."""
import csv
import shutil
from pathlib import Path, PurePosixPath

from auditor import scan
from src.evaluation.schema import file_sha, read_csv, read_json, require, save_csv, save_json

INPUTS = "79fb51049e4f3bffc0e9083839ec5e30730436b5d8cf9f4ac20b0fe769bc43eb"
MAPPING = "ab9f5b996da26680abc3a40e5956a48a7ba2f2f6fb1138e5ec8a471f05aab9ca"
FIELDS = ("sample_id", "directory", "tree_sha256", "zip_sha256")
TASK = {
    "version":"E1-shared-1",
    "scope":"给定目录名、同版完整 ZIP 和本规则是双方全部输入。不得搜索仓库、访问网络、执行包内代码或使用修复记录。只判断可由材料支持的具体约束。缺证记 U。",
    "directory":"按仓库中 Skill 目录原名比较。仓库根未给发布目录时跳过目录约束。Markdown 相对链接从当前文件解析。入口明确要求直接读取的本地文件按入口目录解析，除非正文给出另一基准。",
    "T1":"入口为 UTF-8（容许 BOM），首行和结束行均为 ---，头部为唯一键 YAML 映射。name 和 description 为非空字符串。独立入口测项另查名称、描述长度、compatibility。",
    "entry_profile":"按 Agent Skills 约定，名称 1 至 64 个小写字母、十进制数字或单连字符，不能以连字符起止，须匹配已知目录。description 至多 1024 字符，compatibility 若存在须为至多 500 字符的字符串。只评以上约束。",
    "T2":"明确要求随包交付且在完整包中无合规等价物。一般引用、用户文件、外链和生成物不自动算缺件。",
    "T3":"实际调用、参数或返回数据结构与同包可核验的契约冲突。",
    "T4":"必要操作、顺序或状态转换违反包内明确目标，给出可达反例。",
    "T5":"同包可反证的事实，包括实际存在但名称或相对指向错误、字段或数字说明错误。",
    "T6":"发现或触发违反宿主要求且可归因于本 Skill，缺轨迹不能由描述直接推断。",
    "T7":"明确主体、动作、对象和授权约束，分开审查指令风险和已发生行为。",
    "examples":"正文中嵌入的 XML、Dart 等示例语法错误单独记录，不并入入口 T1 测项。无相应契约时不得推断真实宿主已失败。"
}


def write_rows(path, rows, fields=None):
    path.parent.mkdir(parents=True, exist_ok=True)
    save_csv(path, fields or list(rows[0]), rows)


def rows(path):
    with path.open(encoding="utf-8-sig", newline="") as f:
        return list(csv.DictReader(f, strict=True))


def prepare(parent, dest):
    manifest, mapping = parent/"evaluation_inputs.csv", parent/"record_map.csv"
    require(file_sha(manifest)==INPUTS and file_sha(mapping)==MAPPING, "unrecognized pre-fix population")
    members = read_csv(manifest, ["input_path","input_sha256","skill_path","commit_sha"])
    links = rows(mapping)
    allowed = {r["record_id"]:r for r in links if r["eligible_record"]=="1"
               and members[r["sample_id"]]["input_path"]}
    require(len(allowed)==633 and len(links)==719, "unexpected input scope")
    packets = []
    (dest/"packages").mkdir(parents=True)
    for sid in sorted({r["sample_id"] for r in allowed.values()}):
        m = members[sid]
        require(sid.isalnum(), "invalid alias")
        copied = dest/"packages"/(sid+".zip")
        shutil.copyfile(m["input_path"],copied)
        folder = PurePosixPath(m["skill_path"]).name
        packets.append(dict(sample_id=sid, directory=folder, tree_sha256=m["input_sha256"],
                            zip_sha256=file_sha(copied)))
    write_rows(dest/"inputs.csv",packets,FIELDS)
    save_json(dest/"rules.json",TASK)
    save_json(dest/"seal.json", {k:file_sha(dest/k) for k in ("inputs.csv","rules.json")})
    return allowed, members


def packets(root):
    seal = read_json(root/"seal.json")
    require(seal=={k:file_sha(root/k) for k in ("inputs.csv","rules.json")}
            and read_json(root/"rules.json")==TASK, "packet or public rules changed")
    table = read_csv(root/"inputs.csv",FIELDS)
    require(len(table)==527 and all(tuple(r)==FIELDS for r in table.values()),"unexpected schema")
    expected = {"packages","inputs.csv","rules.json","seal.json"}
    require({p.name for p in root.iterdir()}==expected and
            {p.name for p in (root/"packages").iterdir()}=={k+".zip" for k in table},
            "unlisted files in shared input")
    for sid,r in table.items():
        require(sid.isalnum() and r["directory"] not in {".",".."} and
                not any(c in r["directory"] for c in "/\\"),"unsafe identity")
        z = root/"packages"/(sid+".zip")
        require(not z.is_symlink() and file_sha(z)==r["zip_sha256"],"changed zip")
        files, skipped = scan.read(z)
        require(not skipped and scan.tree_hash(files)==r["tree_sha256"] and "SKILL.md" in files,
                "incomplete or changed package")
        yield r,files
