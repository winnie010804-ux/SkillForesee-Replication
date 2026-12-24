"""SkillLens v0.4.2. Joint resource, procedure and documentation checks.
This module accepts only the current package and an execution profile.
It never takes an event description, original label, a fix or a target line.
"""
import argparse,ast,collections,json,posixpath as pp,re
from pathlib import Path
import scan,path_review,flow

VERSION='0.4.2'
FILES=re.compile(r'^(?:(?:required|bundled|included|supporting|package)\s+)?(?:files|resources|package contents|assets)$|^(?:随包文件|文件清单|资源清单|随附资源|必备文件)$',re.I)
BUNDLE=re.compile(r'\b(?:bundled with (?:this|the) skill|must be bundled|shipped with (?:this|the) skill|required bundled|included in (?:this|the) package)\b|必须随包|随包提供|随附资源|必须随附|包内自带|随技能提供',re.I)
EXEMPT=re.compile(r'\b(?:externally|external|optional|uploaded|user-provided|unbundled|not bundled|not included|not shipped|not supplied|not provided|not required|if available|if present|fallback|placeholder|download|example)\b|可选|不随包|外部|用户提供|用户上传|占位|下载|示例|无需|不要求',re.I)
CMD=re.compile(r'^\s*(?:\$\s*)?(?:python3?|python3\.\d+)\s+((?:\./)?[\w./-]+\.py)(?:\s|$)')
DIRECTIONS={
'T2':'核对交付清单和同版资源。若该项必须随附，补齐资源并用原路径回测。',
'T4':'核对前置条件。在读取前生成目标，或在输入缺失时先暂停并明确提示。',
'T5':'核对已定位的目标职责。确认后修正引用并复查所有重复位置。',
'V':'仅此项约束满足，不表示整个 Skill 可用。',
'U':'保留待核，补充所列证据后再裁决。'}
def tokens(s):
    return {x.rstrip('s') for x in re.findall(r'[a-z][a-z0-9]{2,}',s.lower()) if x not in
            {'the','and','for','from','this','that','into','using','file','files','document','read','load','with','should','must','use','see','before','step','create','generate','instructions','reference','references','guide','guidelines','through','your','other','included','package','bundled'}}
def section_info(contents):
    """Use the target's own title and description, not its filename."""
    lines=contents.splitlines()
    title=next(((i,l[2:]) for i,l in enumerate(lines[:40],1) if l.startswith('# ')),(0,''))
    text=' '.join(l for l in lines[:35] if not l.startswith(('#','name:')) and 'http' not in l)
    return title,tokens(text)

def infer(files,complete=False,fresh=False,**extras):
    if extras:raise TypeError('unsupported profile input')
    raw=path_review.analyze(files,complete)
    # An unreadable document may contain a competing instruction.
    complete=bool(complete and not raw['unread'])
    roots={pp.dirname(p) for p in files if pp.basename(p).casefold()=='skill.md'}
    def owner(p):
        d=pp.dirname(p)
        while True:
            if d in roots:return d
            if not d:return None
            d=pp.dirname(d)
    def rootpath(root,link):
        if root and link.startswith(root+'/'):return pp.normpath(link)
        return pp.normpath(pp.join(root,link))
    def entry(root):return pp.join(root,'SKILL.md')
    def key(c):
        r=owner(c['file'])
        if c['syntax']=='md':return pp.normpath(pp.join(pp.dirname(c['file']),c['link']))
        return rootpath(r,c['link'])
    text={p:b.decode('utf-8-sig',errors='replace') for p,b in files.items() if p.lower().endswith(('.py','.md'))}
    sections={p:flow.section(s) for p,s in text.items() if p.lower().endswith('.md')}
    physical={p:s.splitlines() for p,s in text.items()}
    by=collections.defaultdict(list);cited=collections.defaultdict(list)
    for c in raw['paths']:
        root=owner(c['file']); t=key(c)
        by[root,t].append(c)
        if c['file']==entry(root) and c['relation']=='V' and len(c['found'])==1:
            info=sections.get(c['file'],{}).get(c['line'])
            line=physical[c['file']][c['line']-1]
            if (info and not (flow.DEMO.search(info[1]) or EXEMPT.search(line))) or (not info and CMD.match(line)):
                cited[root,c['found'][0]].append(c)
    events=[];coverage=[];covered=set()
    script_reads=collections.defaultdict(list)
    listed_only={}
    # Bind literal paths in the root inventory and linear plan, including a bare filename.
    extensions=set('txt md mdx rst docx pdf csv tsv xlsx xls ods json jsonl yaml yml xml toml ini cfg html htm css scss js mjs ts tsx py rb sh ps1 r sql swift java kt go rs png jpg jpeg svg gif drawio zip pptx tex tpl j2 jinja2'.split())
    for root in sorted(roots):
        main=entry(root)
        inventory={}
        for i,(_,title,line) in sections.get(main,{}).items():
            if flow.DEMO.search(title):continue
            if not (FILES.fullmatch(title) or BUNDLE.search(line) or flow.READ.search(flow.clean(flow.ORDER.sub(lambda m:m[2],line)))):continue
            for link in flow.names(line):
                if not re.fullmatch(r'(?:\./)?[\w./-]+\.[\w]+',link):continue
                if pp.splitext(link)[1].casefold().lstrip('.') not in extensions:continue
                t=rootpath(root,link)
                if not flow.inside(root,t) or owner(t)!=root:continue
                if any(c['file']==main and c['line']==i for c in by.get((root,t),())):continue
                near=[p for p in files if owner(p)==root and p!=t and
                    (scan.norm(p)==scan.norm(t) or (pp.dirname(p)==pp.dirname(t) and path_review.neighbor(t,p)))]
                rel='V' if t in files else 'U' if not complete or len(near)>1 else 'similar' if near else 'gap'
                inventory.setdefault(t,[]).append(dict(file=main,line=i,relation=rel,syntax='literal',link=link,
                             paths=[t],alternatives=sorted(near),context='document_reference'))
        for t,items in inventory.items():
            if not any(flow.READ.search(flow.clean(flow.ORDER.sub(lambda m:m[2],physical[main][it['line']-1]))) or BUNDLE.search(physical[main][it['line']-1]) for it in items) and (root,t) not in by:
                listed_only[root,t]=items
                continue
            by[root,t].extend(items)
    def point(p,i,reason):return dict(file=p,line=i,reason=reason,sha256=scan.sha(files[p]))
    def emit(root,t,y,rule,ev,why,need='',candidate='',scope='package'):
        seen=set();loc=[]
        for a in ev:
            f=(a['file'],a['line'],a['reason'])
            if f not in seen:loc.append(a);seen.add(f)
        eid=scan.sha(json.dumps([root,t,rule,loc],sort_keys=True).encode())[:16]
        events.append(dict(id=eid,skill=root or '.',target=t,verdict=y,rule=rule,scope=scope,
                      evidence=loc,reason=why,missing=need,alternative=candidate,advice=DIRECTIONS[y]))
        covered.add((root,t))
    def plan(root,t,events_for_path,src,profile,extra=None):
        if not flow.inside(root,t) or owner(t)!=root:return
        a=events_for_path
        if not any(op=='read' for _,op in a):return
        first=min(i for i,op in a if op=='read')
        acts={op for i,op in a}
        facts=(extra or [])+[point(src,i,op) for i,op in sorted(a)]
        before={op for i,op in a if i<first}
        role_conflict=False
        for c in by.get((root,t),[]):
            if c['file']!=entry(root):continue
            ctx=sections[c['file']].get(c['line'])
            if ctx and BUNDLE.search(ctx[2]) and not EXEMPT.search(ctx[2]):role_conflict=True
        if role_conflict and {'user','write','generated'}&acts:
            emit(root,t,'U','bundle_conflict',facts,'声明随附，同时又明确指定另一提供来源。','先核对文件身份和起始状态。',scope=profile)
        elif 'user' in acts and {'generated','write'}&acts:
            emit(root,t,'U','responsibility_conflict',facts,'同一输入同时声明由用户和流程准备。','明确该执行分支的责任。',scope=profile)
        elif 'user' in acts:
            if 'guard' in before:
                emit(root,t,'V','guard_before_read',facts,'上传缺失时已要求先暂停并提示。',scope=profile)
            elif not complete:
                emit(root,t,'U','partial_plan',facts,'不完整输入无法排除其他检查。','完整交付范围。',scope=profile)
            else:
                emit(root,t,'T4','missing_guard',facts,'在用户尚未上传这一条件下，顺序计划没有在读取之前安排输入检查与暂停提示。',scope='input_absent')
        elif 'write' in acts or 'generated' in acts:
            if 'write' in before:
                emit(root,t,'V','write_precedes_read',facts,'同一条顺序路径先写后读。仅检查操作次序。',scope=profile)
            elif not complete or not fresh or t in files:
                emit(root,t,'U','initial_state',facts,'读取前未发现生成，但不能排除已有或外部生成的输入。','完整文件树、无先前产物的初始条件。',scope=profile)
            elif 'guard' in acts:
                emit(root,t,'U','guarded_generation',facts,'流程中存在条件检查。','需分支轨迹。',scope=profile)
            else:
                emit(root,t,'T4','read_before_production',facts,'在干净起点上首次读取早于同一目标的写入，或缺少明确承诺的生成步骤。',scope=profile)
    # Bound the plan to the root entry, never combine timelines from separate guides.
    for root in sorted(roots):
        main=entry(root)
        if main not in text:
            coverage.append([main,'entry_not_bound']);continue
        extracted,skipped=flow.ordered(text[main])
        if skipped:coverage.append([main,skipped])
        for path,ops in extracted:
            plan(root,rootpath(root,path),ops,main,'numbered_plan')
        commands={}
        for i,l in enumerate(physical[main],1):
            cmd=CMD.match(l)
            if not cmd or re.search(r'[;&|<>]',l):continue
            head=next((v[1] for j,v in reversed(list(sections[main].items())) if j<=i),'')
            if flow.DEMO.search(head) or re.search(r'\b(?:example|optional|sample)\b',l,re.I):continue
            script=rootpath(root,cmd[1])
            if script in files and owner(script)==root:commands.setdefault(script,i)
        for script,i in commands.items():
            try: ops=flow.script_ops(text[script],script)
            except (flow.Unsupported,SyntaxError,ValueError,RecursionError,MemoryError):
                coverage.append([script,'python_outside_linear_subset']);continue
            for target,seq in sorted(ops.items()):
                if all(action=='read' for _,action in seq) and owner(target)==root:
                    if (root,target) in listed_only:
                        by[root,target].extend(listed_only.pop((root,target)))
                    script_reads[root,target].extend([point(main,i,'entry_command')]+[point(script,n,'pathlib_read') for n,_ in seq])
                plan(root,target,seq,script,'python_straight_line',[point(main,i,'entry_command')])
    # Cross-check two independent objects. Name similarity is only a retrieval aid.
    def identities(root,t,refs):
        hits={}
        if not complete or t in files:return hits
        for (r,physical_path),links in cited.items():
            if r!=root or pp.dirname(physical_path)!=pp.dirname(t) or physical_path==t:continue
            if physical_path not in text or path_review.suffix(t)!=path_review.suffix(physical_path):continue
            content=text[physical_path]
            for c in refs:
                if c['file']==physical_path or c['file']==entry(root):continue
                orig=physical[c['file']][c['line']-1]
                if EXEMPT.search(orig) or c['context']=='possible_output':continue
                si=sections[c['file']].get(c['line'])
                if si and flow.DEMO.search(si[1]):continue
                if not si and not CMD.match(orig):continue
                if not re.search(r'\b(?:using|use|read|load|run|invoke|python3?|open|see|consult|follow)\b|读取|参照|使用|运行|查看',orig,re.I):continue
                anchor=None
                if t.endswith('.py') and physical_path in c['alternatives']:
                    try:module=ast.parse(content)
                    except (SyntaxError,ValueError,RecursionError,MemoryError):continue
                    doc=ast.get_docstring(module,clean=False)
                    if not doc or len(module.body)<2:continue
                    for j,l in enumerate(doc.splitlines()):
                        cmd=CMD.match(l)
                        if cmd and pp.basename(cmd[1])==pp.basename(t):
                            anchor=point(physical_path,module.body[0].lineno+j,'module_usage_matches_missing_name');break
                if t.endswith('.md') and si:
                    (n,title),description=section_info(content)
                    concepts=tokens(path_review.stem(t))
                    ctx=tokens(orig.replace(c['link'],''))
                    overlap=(ctx & description)-concepts
                    if concepts and concepts<=tokens(title) and len(overlap)>=2:
                        anchor=point(physical_path,n,'title_and_context:'+','.join(sorted(overlap)))
                if anchor:
                    hits[physical_path]=[point(entry(root),links[0]['line'],'entry_points_to_existing_target'),anchor,
                                         point(c['file'],c['line'],'contradicting_reference')]
        return hits
    for (root,t),refs in sorted(by.items()):
        if (root,t) in covered:continue
        problems=[c for c in refs if c['relation']!='V']
        main=entry(root)
        observations=list(script_reads[root,t]);markers={'read'} if observations else set()
        for c in refs:
            line=physical[c['file']][c['line']-1]
            observations.append(point(c['file'],c['line'],c['relation']))
            info=sections[c['file']].get(c['line'])
            if c['context']=='possible_output':markers.add('output')
            if not info:continue
            _,title,_=info
            if flow.DEMO.search(title) or EXEMPT.search(line) or flow.CONTROL.search(line):markers.add('ambiguous');continue
            if flow.INPUT.search(line) or flow.PRODUCED.search(line):markers.add('other_source')
            if c['file']!=main:continue
            if FILES.fullmatch(title) and re.match(r'^\s*[-*+]\s+',line):markers.add('inventory')
            if BUNDLE.search(line) and len(flow.names(line))==1:markers.add('bundle')
            normalized=flow.clean(flow.ORDER.sub(lambda m:m[2],line))
            if flow.READ.search(normalized) and len(flow.names(line))==1:
                if re.search(r'\b(?:if|unless|when|after)\b|如果|仅当|若|之后',line,re.I):markers.add('ambiguous')
                else:markers.add('read')
            if flow.WRITE.search(normalized):markers.add('other_source')
        packaged='read' in markers and bool({'inventory','bundle'}&markers)
        conflicting=bool({'ambiguous','output','other_source'}&markers)
        if not problems:
            if packaged and not conflicting and t in files:
                emit(root,t,'V','bundled_path_present',observations,'已声明的随附路径可达，未验证目标内容。')
            continue
        if not complete or not all(c['paths'] for c in problems) or main not in text or owner(t)!=root or not flow.inside(root,t):
            emit(root,t,'U','unbound',observations,'目录、所属 Skill 或路径基准不足。','同版完整包和路径边界。');continue
        if any(c['relation']=='V' for c in refs) or conflicting:
            emit(root,t,'U','context',observations,'存在输出、外部输入、示例、可选项或不同基准。','确认前置条件与资源责任。');continue
        hits=identities(root,t,problems)
        if len(hits)==1 and not packaged:
            dst,anchors=next(iter(hits.items()))
            emit(root,t,'T5','cross_document_identity',anchors+observations,
                '同一版入口指向实际目标。目标内部的用法或标题及内容与失效引用相符。','',dst)
        elif hits or any(c['alternatives'] for c in problems):
            emit(root,t,'U','identity_unproven',observations,'存在其他候选，身份尚不能唯一确认。','同版内容身份与适用分支。')
        elif packaged and t not in files and all(c['relation']=='gap' for c in problems):
            emit(root,t,'T2','required_and_absent',observations,'入口或其绑定脚本要求读取固定路径，且有清单或随附声明。同版完整包中无目标和已识别替代。',scope='fixed_path_as_declared')
        else:
            emit(root,t,'U','obligation_unproven',observations,'发现路径线索，未建立随附责任或指向身份。','明确同版清单、生成者或目标身份。')
    # Report exactly matched path observations separately. Absence of a flagged event is not a pass.
    return dict(version=VERSION,tree_digest=raw['tree_digest'],complete=complete,fresh=fresh,files=len(files),
       markdown=raw['markdown'],unread=raw['unread'],other_checks=raw['other_checks'],skipped=coverage,
       path_counts=dict(collections.Counter(c['relation'] for group in by.values() for c in group)),counts=dict(collections.Counter(r['verdict'] for r in events)),events=events)
def run(source,complete=False,fresh=False):
    files,skips=scan.read(source)
    return dict(infer(files,complete and not skips,fresh),excluded=skips)
if __name__=='__main__':
    p=argparse.ArgumentParser(description='Scan one Skill folder, ZIP or markdown. No evaluation inputs.')
    p.add_argument('source')
    p.add_argument('--complete',action='store_true',help='Attest this is a complete same-version package')
    p.add_argument('--fresh',action='store_true',help='Assess a first run with no previous artifacts or pre-run generators')
    a=p.parse_args()
    print(json.dumps(run(a.source,a.complete,a.fresh),ensure_ascii=False,indent=1))
