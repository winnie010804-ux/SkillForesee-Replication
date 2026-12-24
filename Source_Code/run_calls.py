import sys,csv,sqlite3,base64,json
from pathlib import Path
from collections import Counter
import argparse
assert __debug__, 'Run without -O'
home=Path(__file__).resolve().parent
data_dir=home.parent/'Research_Data/calls'
ref_dir=home.parent/'Experimental_Results/calls'
parser=argparse.ArgumentParser(description='Replay a fixed call set using a local GitSkills sample.')
parser.add_argument('database',type=Path)
parser.add_argument('--cache',type=Path,help='Git blob JSON files named by object ID')
args=parser.parse_args()
sys.path.insert(0,str(home/'t3'))
from parser_review import words, reference_direct, variant
expected_objects=set((data_dir/'cache_objects.txt').read_text().split())
observed={}
if args.cache:
    assert args.cache.is_dir()
    for h in expected_objects:
        p=args.cache/(h+'.json')
        if p.exists():
            b=base64.b64decode(json.loads(p.read_bytes())['content'])
            observed[h]=b.decode('utf-8')

import crosscheck, third as t, evaluate as e, forwarding as f, extended as ex
from cli_contract import Unknown,declarations
from supplement import git
from extract_calls import load
db=args.database
assert all(git(b.encode())==h for h,b in observed.items())
con=sqlite3.connect(db.resolve().as_uri()+'?mode=ro',uri=True)
def data():
    for r,cmd,s,body in load(db,data_dir/'locations.jsonl'):
        ref=dict(r,doc=r['blob'])
        repo,p=con.execute('select repo_full_name,path from artifacts where file_sha=? and dedup_primary=1',(r['blob'],)).fetchone()
        path=cmd.split()[1].removeprefix('./')
        def read(q,restore):
            rec=con.execute("select entry_sha,content from artifact_siblings where repo_full_name=? and artifact_path=? and entry_name=? and entry_type='file'",(repo,p,q)).fetchone()
            if not rec:return None
            h,b=rec
            
            if not b and restore:b=observed.get(h)
            if b:assert git(b.encode())==h
            return b
        yield ref,cmd,s,s or read(path,True),body,lambda q,restore:read(str(Path(path).parent/q),restore)
def primary(p,a):return ex.check(p,a)[0]
def off(*args):raise Unknown('disabled')
def legacy(src):
    try:return declarations(src)[0]
    except Unknown as exc:return str(exc)
def no_templates(line):raise Unknown('template')
def no_rich(line):
    from cli_contract import words
    return words(line)[2:]
def without_constraints(obj,c,tree):
    if any(k.arg=='nargs' and ex.ast.unparse(k.value)!="'?'" for k in c.keywords):raise Unknown('variable_arity')
    return arg(obj,c,tree)
arg=ex.argument
arms={'full':[], 'no_cross':[(t,'forwarded',off),(t,'linked',off)],
      'no_ast_ext':[(t,'model',legacy),(e,'model',legacy),(t,'positional',off),(t,'forwarded',off),(t,'linked',off)],
      'no_template':[(t,'variants',no_templates)],
      'no_constraints':[(t,'variants',no_templates),(e,'tokens',no_rich),(ex,'argument',without_constraints)],
      'no_context':[], 'no_crosscheck':[(x,'test',primary) for x in (e,t,crosscheck)]}
# Remove the second checker, retaining the primary parser and illegal-option control.
def run(arm,s,cmd,body,lookup):
    base=e.baseline(s,cmd)
    if base!='U':return base,'original'
    try:return t.decide(s,cmd,'' if arm=='no_context' else body,lookup)
    except (Unknown,SyntaxError,ValueError,TypeError,RecursionError) as err:return 'U',str(err)[:55]
checks={}
rows=[]
for ref,cmd,s,recovered,body,lookup in data():
    x=dict(doc=ref['doc'],line=ref['line'],repo=ref['repo'],bound=int(bool(s)),restored=int(bool(recovered)))
    x['original']=e.baseline(s,cmd);x['original_plus']=e.baseline(recovered,cmd)
    x['new_raw']=run('full',s,cmd,body,lambda q:lookup(q,False))[0]
    for arm,edits in arms.items():
        keep=[(m,k,getattr(m,k)) for m,k,_ in edits]
        if edits:e.model.cache_clear()
        try:
            for m,k,v in edits:setattr(m,k,v)
            x[arm],x[arm+'_reason']=run(arm,recovered,cmd,body,lambda q:lookup(q,True))
        finally:
            for m,k,v in keep:setattr(m,k,v)
            if edits:e.model.cache_clear()
    if x['original']=='I':
        argv=words(cmd)[2:]
        verdict,decl,end=reference_direct(s,argv)
        unknown={v.partition('=')[0] for v in argv if v.startswith('--') and v.partition('=')[0] not in decl}
        alt=variant(argv,unknown)
        check=''.join(reference_direct(s,a)[0] for a in (argv,alt,argv))
        assert check=='IVI'
        checks[(ref['doc'],str(ref['line']))]=(min(decl.values()),end,check)
    rows.append(x)
assert len(rows)==1583
def write(name,items):
    with (out/name).open('w',newline='') as fp:
        w=csv.DictWriter(fp,fieldnames=list(items[0]));w.writeheader();w.writerows(items)
out=home.parent/'reproduced'/('restored_calls' if args.cache else 'raw_calls')
out.mkdir(exist_ok=True,parents=True)
write('calls.csv',rows)
summary=[]
for k in ['original','original_plus','new_raw',*arms]:
    c=Counter(x[k] for x in rows)
    change=[x for x in rows if x[k]!=x['full']]
    item=dict(arm=k,V=c['V'],I=c['I'],U=c['U'],decided=c['V']+c['I'],lost=sum(x[k]=='U' for x in change),gained=sum(x['full']=='U' for x in change),switch=sum('U' not in (x[k],x['full']) for x in change),changed_repos=len({x['repo'] for x in change}),symbolic=sum(x.get(k+'_reason')=='symbolic' for x in rows))
    print(*item.values());summary.append(item)
write('cli_summary.csv',summary)

expected={(r['doc'],r['line']):(int(r['start']),int(r['parse']),r['second_read']) for r in csv.DictReader(open(ref_dir/'parser_checks.csv'))}
assert checks==expected and len(checks)==21
fields=['doc','repo','line','bound','original','new_raw']
if args.cache:fields=list(rows[0])
for i,(a,b) in enumerate(zip(rows,csv.DictReader(open(ref_dir/'calls.csv')),strict=True)):
    for k in fields:
        assert str(a[k])==b[k],(i,k,a[k],b[k])
print('PASS 21 parser checks and 1583 calls', 'all arms' if args.cache else 'original and extended on raw inputs only')
