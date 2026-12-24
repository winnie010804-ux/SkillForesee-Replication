"""Read-only Skill package inspection. Findings are review candidates, not failure labels."""
import argparse
import hashlib
import ipaddress
import json
import os
import re
import socket
import subprocess
import sys
import urllib.error
import urllib.parse
import urllib.request
from collections import Counter
from datetime import date, datetime, timezone
from pathlib import Path

VERSION = '2.2.0'
try:
    import yaml
except ImportError:
    yaml = None

SKIP_DIRS = {'.git', 'node_modules', '.venv', 'venv', '__pycache__'}
TEXT_SUFFIXES = {'.md', '.txt', '.py', '.js', '.ts', '.json', '.yaml', '.yml', '.sh', '.toml'}


def digest(value):
    return hashlib.sha256(value.encode('utf-8')).hexdigest()


def frontmatter(content):
    """Returns metadata, body, errors, parser. Never calls a handwritten parser YAML-valid."""
    lines = content.lstrip('\ufeff').splitlines()
    if not lines or lines[0].strip() != '---':
        return {}, content, ['缺少开头 frontmatter 分隔符'], 'none'
    end = next((i for i in range(1, len(lines)) if lines[i].strip() == '---'), None)
    if end is None:
        return {}, content, ['frontmatter 未关闭'], 'none'
    raw = '\n'.join(lines[1:end])
    body = '\n'.join(lines[end + 1:])
    if yaml is None:
        return {}, body, [], 'unavailable'
    class UniqueLoader(yaml.SafeLoader):
        pass
    def mapping(loader, node, deep=False):
        result = {}
        for keynode, valnode in node.value:
            key = loader.construct_object(keynode, deep=deep)
            if not isinstance(key, str):
                raise ValueError('元数据键必须为字符串')
            if key in result:
                raise ValueError('重复元数据键: ' + key)
            result[key] = loader.construct_object(valnode, deep=deep)
        return result
    UniqueLoader.add_constructor(yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG, mapping)
    try:
        data = yaml.load(raw, Loader=UniqueLoader)
        if not isinstance(data, dict):
            return {}, body, ['frontmatter 必须为映射对象'], 'PyYAML'
        errors = []
        for k in ('name', 'description'):
            if not isinstance(data.get(k), str) or not data[k].strip():
                errors.append(k + ' 必须为非空字符串')
        return data, body, errors, 'PyYAML'
    except (yaml.YAMLError, ValueError, TypeError, RecursionError) as exc:
        return {}, body, ['YAML 解析失败: ' + str(exc)[:300]], 'PyYAML'


def walk_files(root, excludes=()):
    skipped = []
    found = []
    def onerror(error):
        skipped.append({'path': str(error.filename), 'reason': str(error)})
    for base, dirs, files in os.walk(root, followlinks=False, onerror=onerror):
        keep = []
        for d in sorted(dirs):
            path = Path(base) / d
            rel = path.relative_to(root).as_posix()
            if path.is_symlink():
                skipped.append({'path': rel, 'reason': 'symlink_directory'})
            elif d in SKIP_DIRS or any(rel == e or rel.startswith(e.rstrip('/') + '/') for e in excludes):
                skipped.append({'path': rel, 'reason': 'excluded_directory'})
            else:
                keep.append(d)
        dirs[:] = keep
        for f in sorted(files):
            path = Path(base) / f
            if path.is_symlink():
                skipped.append({'path': path.relative_to(root).as_posix(), 'reason': 'symlink_file'})
            else:
                found.append(path)
    return found, skipped


def public_url(url):
    parsed = urllib.parse.urlsplit(url)
    if parsed.scheme not in ('http', 'https') or not parsed.hostname or parsed.username or parsed.password:
        raise ValueError('不支持的 URL 或包含凭据')
    if parsed.hostname.lower() in ('localhost',) or parsed.hostname.lower().endswith('.local'):
        raise ValueError('跳过本地网络地址')
    addresses = socket.getaddrinfo(parsed.hostname, parsed.port or (443 if parsed.scheme == 'https' else 80))
    if not addresses or any(not ipaddress.ip_address(row[4][0]).is_global for row in addresses):
        raise ValueError('跳过非公共网络地址')
    return url


class PublicRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        public_url(newurl)
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def probe_url(url, timeout=5):
    try:
        public_url(url)
        opener = urllib.request.build_opener(PublicRedirect())
        for method in ('HEAD', 'GET'):
            req = urllib.request.Request(url, method=method, headers={'User-Agent': 'skill-audit/2.0', 'Range': 'bytes=0-0'})
            try:
                with opener.open(req, timeout=timeout) as response:
                    return {'status': 'reachable', 'http_status': response.status, 'method': method,
                            'final_url': response.geturl(), 'note': '可访问不证明内容正确'}
            except urllib.error.HTTPError as exc:
                code = exc.code
                exc.close()
                if code in (405, 501) and method == 'HEAD':
                    continue
                return {'status': 'not_found' if code in (404, 410) else 'inconclusive',
                        'http_status': code, 'method': method, 'note': '单次 HTTP 观测，需人工核实'}
    except ValueError as exc:
        return {'status': 'skipped', 'note': str(exc)}
    except (OSError, urllib.error.URLError, TimeoutError) as exc:
        return {'status': 'inconclusive', 'note': type(exc).__name__}


def last_git_update(package):
    try:
        top = subprocess.run(['git', '-C', str(package), 'rev-parse', '--show-toplevel'], capture_output=True, text=True, timeout=5)
        if top.returncode:
            return None
        rel = package.relative_to(Path(top.stdout.strip()).resolve()).as_posix()
        result = subprocess.run(['git', '-C', top.stdout.strip(), 'log', '-1', '--format=%cI', '--', rel], capture_output=True, text=True, timeout=5)
        return result.stdout.strip() or None if result.returncode == 0 else None
    except (OSError, ValueError, subprocess.TimeoutExpired):
        return None


def audit_directory(root, only_skill=None, check_urls=False, as_of=None, max_age=90,
                    excludes=(), source_id=None, max_urls=30, max_file_bytes=2_000_000, rules_file=None, rule_context=None):
    root = Path(root).expanduser().resolve()
    if not root.is_dir():
        raise ValueError('扫描目录不存在或不是目录')
    now = as_of or datetime.now(timezone.utc).date()
    sid = source_id or 'local:' + digest(str(root))[:24]
    from evidence_rules import load_rules, inspect
    pack = load_rules(rules_file, sid, rule_context) if rules_file else None
    allfiles, skipped = walk_files(root, excludes)
    discovery_roots = sorted({p.parent for p in allfiles if p.name == 'SKILL.md'})
    roots = discovery_roots
    if only_skill:
        matches = [p for p in roots if p.name == only_skill or p.relative_to(root).as_posix() == only_skill]
        if len(matches) > 1:
            raise ValueError('同名 Skill 不唯一，请使用相对路径: ' + ', '.join(p.relative_to(root).as_posix() for p in matches))
        roots = matches
    url_cache = {}
    reports = []
    for package in roots:
        relpackage = package.relative_to(root).as_posix()
        files = []
        for p in allfiles:
            if package == p.parent or package in p.parents:
                # Nested packages own their files; scan each exactly once.
                owners = [r for r in discovery_roots if r == p.parent or r in p.parents]
                if max(owners, key=lambda x: len(x.parts)) == package:
                    files.append(p)
        texts, filehashes, coverage = {}, {}, []
        for p in files:
            rel = p.relative_to(root).as_posix()
            if p.suffix.lower() not in TEXT_SUFFIXES:
                coverage.append({'path': rel, 'reason': 'non_text_extension'})
                continue
            try:
                if p.stat().st_size > max_file_bytes:
                    coverage.append({'path': rel, 'reason': 'file_size_limit'})
                    continue
                raw = p.read_bytes()
                texts[p] = raw.decode('utf-8-sig')
                filehashes[rel] = hashlib.sha256(raw).hexdigest()
            except (UnicodeError, OSError) as exc:
                coverage.append({'path': rel, 'reason': type(exc).__name__})
        from repository_checks import inspect_repository
        repo_findings, command_coverage, repo_facts = inspect_repository(texts, root, allfiles, max_file_bytes)
        fingerprint = digest(json.dumps({'files': filehashes, 'repository_facts': repo_facts}, sort_keys=True) + (pack['sha256'] if pack else ''))
        issues = []
        def add(rule, category, severity, message, path, line, evidence, target='', kind='candidate'):
            rel = path.relative_to(root).as_posix()
            key = digest('|'.join([sid, relpackage, rule, rel, target or evidence]))[:32]
            if any(i['id'] == key for i in issues):
                return
            issues.append({'id': key, 'rule': rule, 'type': category, 'severity': severity,
                           'kind': kind, 'message': message, 'file': rel, 'line': line,
                           'evidence': evidence[:1000], 'target': target, 'fingerprint': fingerprint,
                           'machine_status': 'unreviewed'})
        for rule, message, path, line, evidence, target in repo_findings:
            add(rule, 'T4', 'warning', message, path, line, evidence, target)
        main = package / 'SKILL.md'
        meta, body, errors, parser = frontmatter(texts.get(main, ''))
        if main not in texts:
            add('file.unreadable', 'coverage', 'warning', '主文件未完成读取，无法判断格式', main, 1, '参见跳过记录', kind='coverage')
            errors = []
        for error in errors:
            add('frontmatter.invalid', 'D', 'error', error, main, 1, error)
        if parser == 'unavailable':
            add('yaml.unavailable', 'coverage', 'warning', '未安装 PyYAML，完整 YAML 校验未执行', main, 1, 'pip install -r requirements.txt', kind='coverage')
        for p, text in texts.items():
            for lineno, line in enumerate(text.splitlines(), 1):
                if p.suffix.lower() == '.md':
                    targets = re.findall(r'\[[^\]\n]*\]\(<?([^\s)>]+)>?(?:\s+[^)]*)?\)', line)
                    bare = re.fullmatch(r'\s*`?((?:references|shared|scripts)/[^\s`]+\.(?:md|py|sh|json))`?\s*', line)
                    if bare:
                        targets.append(bare.group(1))
                    targets.extend(re.findall(r'`((?:\./)?(?:references|shared|scripts)/[^`\s]+\.(?:md|py|sh|json))`', line))
                    for target in targets:
                        if target.lower() in {'url', 'link', 'path', '...', 'link-url', 'your-url'}:
                            continue
                        u = urllib.parse.urlsplit(target)
                        if u.scheme or u.netloc or target.startswith(('#', '/', '~')):
                            continue
                        if not u.path or any(x in u.path for x in ('{', '}', '*', '<', '>')):
                            continue
                        resolved = (p.parent / urllib.parse.unquote(u.path)).resolve()
                        if root != resolved and root not in resolved.parents:
                            add('link.outside_scope', 'coverage', 'info', '引用目标在扫描范围外，未判断是否存在', p, lineno, line, target, kind='coverage')
                        elif not resolved.exists():
                            add('link.internal_missing', 'I-internal', 'warning', '内部引用目标不存在', p, lineno, line, target)
                for match in re.finditer(r'\b(?:cached|verified_at)\s*:\s*(\d{4}-\d{2}-\d{2})', line, re.I):
                    try:
                        age = (now - date.fromisoformat(match.group(1))).days
                    except ValueError:
                        continue
                    if age > max_age:
                        add('freshness.review_due', 'maintenance', 'info', f'日期距基准日 {age} 天，建议复核', p, lineno, line, match.group(1), kind='reminder')
                if check_urls:
                    for url in re.findall(r'https?://[^\s<>"\'`\]\)]+', line):
                        url = url.rstrip('.,;')
                        parsed_url = urllib.parse.urlsplit(url)
                        # Query parameters and fragments may contain user data; do not send them.
                        if parsed_url.query or parsed_url.username or parsed_url.password or any(c in url for c in '{}'):
                            url_cache['redacted:' + digest(url)[:16]] = {'status': 'skipped', 'note': '含查询参数、凭据或模板变量，未发送请求'}
                            continue
                        url = urllib.parse.urlunsplit(parsed_url._replace(fragment=''))
                        if url not in url_cache:
                            url_cache[url] = probe_url(url) if sum(v['status'] not in ('budget_skipped','skipped') for v in url_cache.values()) < max_urls else {'status': 'budget_skipped'}
                        result = url_cache[url]
                        if result['status'] == 'not_found':
                            add('link.http_not_found', 'I-external', 'warning', f'观测到 HTTP {result["http_status"]}，待核实', p, lineno, line, url)
        rule_coverage = []
        if pack:
            matches, rule_coverage = inspect(texts, root, pack)
            for rule, path, line in matches:
                evidence = ('匹配原文: ' + rule['needle'] + '\n核实后的写法/事实: ' + rule['expected'] +
                            '\n来源: ' + rule['source_url'] + '\n版本: ' + rule['source_revision'])
                add('evidence.' + rule['id'], rule['type'], 'warning',
                    '命中已知问题规则，需核对上下文与适用版本', path, line, evidence,
                    rule['id'])
                issues[-1]['rule_evidence'] = {k: rule[k] for k in
                    ('evidence_file','evidence_sha256','evidence_quote','source_url','source_revision','expected')}
                issues[-1]['rule_context'] = rule_context
        git_at = last_git_update(package)
        if git_at:
            try:
                age = (now - datetime.fromisoformat(git_at).date()).days
                if age > max_age:
                    add('maintenance.git_age', 'maintenance', 'info', f'Git 包修改距基准日 {age} 天，建议复核', main, 1, git_at, 'git_last_change', kind='reminder')
            except ValueError:
                pass
        counts = Counter(i['kind'] for i in issues)
        reports.append({'id': digest(sid + '|' + relpackage)[:24], 'name': meta.get('name') if isinstance(meta.get('name'), str) else package.name,
                        'path': relpackage, 'fingerprint': fingerprint, 'yaml_parser': parser,
                        'last_modified': git_at, 'time_source': 'git_package_committer' if git_at else 'unknown',
                        'rule_coverage': rule_coverage, 'command_coverage': command_coverage, 'repository_facts': repo_facts, 'file_hashes': filehashes, 'files_scanned': len(texts), 'skipped_files': coverage, 'issues': issues,
                        'counts': dict(counts)})
    return {'schema_version': 2, 'tool_version': VERSION, 'source_id': sid, 'root': str(root),
            'evidence_rules': {'enabled': bool(pack), 'sha256': pack['sha256'] if pack else None, 'context': rule_context, 'mode': 'literal_known_issue_check'},
            'observed_at': datetime.now(timezone.utc).isoformat(), 'as_of': now.isoformat(), 'options': {'max_file_bytes': max_file_bytes, 'max_age_days': max_age, 'check_urls': check_urls, 'max_urls': max_urls, 'excludes': list(excludes)},
            'coverage': {'skills_found': len(reports), 'discovery_skips': skipped, 'urls': url_cache,
                         'not_implemented': ['任意工作目录和完整 shell 语义', 'mise 任务解析与全局配置核查', '评测配置语义自引用和流程必需步骤', 'API/Schema 与实际端点核验', 'SDK 版本兼容性', '模型停用事实核验', '行为/安全/触发评估', 'Markdown 锚点与动态路径解析'],
                         'note': '无发现不代表健康；结果是当前文件扫描线索，不是历史失效事件集。'},
            'reports': reports}


def main():
    p = argparse.ArgumentParser(description='Skill Audit Kit 2 — 只读扫描整个 Skill 包，输出待审线索')
    p.add_argument('skills_dir');p.add_argument('--json', action='store_true')
    p.add_argument('--output', help='保存 JSON 报告文件')
    p.add_argument('--skill', help='唯一目录名或扫描根下相对路径')
    p.add_argument('--source-id', help='稳定仓库标识，例如 owner/repository')
    p.add_argument('--exclude', action='append', default=[], help='排除相对目录，可重复；不默认排除隐藏目录')
    p.add_argument('--check-urls', action='store_true');p.add_argument('--max-urls', type=int, default=30)
    p.add_argument('--as-of', type=date.fromisoformat, help='固定日期 YYYY-MM-DD')
    p.add_argument('--max-file-bytes', type=int, default=2_000_000)
    p.add_argument('--max-age', type=int, default=90, help='维护提醒阈值，不代表失效期限')
    p.add_argument('--rules', help='有本地证据与哈希的 JSON 规则包')
    p.add_argument('--rule-context', help='显式确认规则适用的比较条件')
    args = p.parse_args()
    if args.max_urls < 0 or args.max_age < 1 or args.max_file_bytes < 1:
        p.error('max-urls 必须非负，max-age 与 max-file-bytes 必须为正数')
    try:
        data = audit_directory(args.skills_dir, args.skill, args.check_urls, args.as_of, args.max_age, args.exclude, args.source_id, args.max_urls, max_file_bytes=args.max_file_bytes, rules_file=args.rules, rule_context=args.rule_context)
    except (ValueError, OSError) as exc:
        print(str(exc), file=sys.stderr);return 2
    output = json.dumps(data, ensure_ascii=False, indent=2)
    if args.output:
        Path(args.output).write_text(output, encoding='utf-8')
    if args.json:
        print(output)
    else:
        print(f'Skill Audit Kit {VERSION} | {len(data["reports"])} 个 Skill | 基准日 {data["as_of"]}')
        for r in data['reports']:
            print(f'\n{r["path"]} — {r["name"]} | {len(r["issues"])} 条线索 | {r["files_scanned"]} 个文件')
            for i in r['issues']:
                print(f'  [{i["kind"]}/{i["type"]}] {i["file"]}:{i["line"]} {i["message"]}')
        print('\n未发现线索不等于无缺陷。完整覆盖与未执行检查见 JSON。')
    return 0 if data['reports'] else 2


if __name__ == '__main__':
    raise SystemExit(main())
