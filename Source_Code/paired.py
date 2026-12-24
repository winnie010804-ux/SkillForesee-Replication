"""Deterministic fixtures. Pass only package bytes and public settings to the detector."""
import csv, json, sys
from pathlib import Path
import skilllens
HEAD = "---\nname: report\ndescription: Prepare report\n---\n"


def pack(body, **files):
    return {"SKILL.md": HEAD+body, **files}


def steps(*lines):
    return "## Steps\n"+"".join(f"{n}. {s}\n" for n,s in enumerate(lines,1))


def pipeline(cols="['id','name']", reverse=False, key="'name'", alias=False):
    write = f"""import csv
with open('report.csv','w',newline='') as f:
    writer = csv.DictWriter(f, fieldnames={cols})
    writer.writeheader()
    writer.writerow({{'id': 1}})
"""
    read = f"""import csv
with open('report.csv') as f:
    for row in csv.DictReader(f):
        result = row[{key}]
"""
    if alias:
        read=read.replace('import csv','import csv as c').replace('csv.DictReader','c.DictReader')
    items=['python scripts/export.py','python scripts/read.py']
    return pack(steps(*(items[::-1] if reverse else items)),**{'scripts/export.py':write,'scripts/read.py':read})


def cases():
    for field in ['name','description']:
        yield 'T1',field,pack(''),{'SKILL.md':HEAD.replace(field+': ',field+': # ')},{}
    for ext in ['json','md']:
        name='docs/config.'+ext
        text='Must ship with: `'+name+'`'
        yield 'T2',ext,pack(text,**{name:'{}'}),pack(text),{}
    for opt in ['--quiet','--dry-run']:
        script="import argparse\np=argparse.ArgumentParser()\np.add_argument('"+opt+"',action='store_true')\np.parse_args()"
        def cli(arg):
            return pack('```bash\npython scripts/tool.py '+arg+'\n```',**{'scripts/tool.py':script})
        yield 'T3',opt,cli(opt),cli('--invalid'),{}
    f='`report.csv`'
    gen='Generate '+f
    use='Read '+f
    call='Run workflow `prepare.md`'
    def sub(body, *inner):
        return pack(body,**{'prepare.md':steps(*inner)})
    yield 'T4','reverse',sub(steps(call,use),gen),sub(steps(use,call),gen),{}
    yield 'T4','delete',sub(steps(gen,call,use),use),sub(steps(gen,call,use),'Delete '+f),{}
    yield 'T4','csv',pipeline(),pipeline(reverse=True),{}
    yield 'T4','alias',pipeline(alias=True),pipeline(alias=True,reverse=True),{}
    def helper(pkg):
        result = pkg.copy()
        src = result['scripts/read.py']
        result['scripts/read.py'] = 'import csv\ndef read():\n'+''.join('    '+line+'\n' for line in src.splitlines()[1:])+'read()\n'
        return result
    def from_import(pkg):
        result = pkg.copy()
        result['scripts/read.py'] = result['scripts/read.py'].replace('import csv','from csv import DictReader').replace('csv.DictReader','DictReader')
        return result
    yield 'T4','from_import',from_import(pipeline()),from_import(pipeline(reverse=True)),{}
    yield 'T5','from_import',from_import(pipeline()),from_import(pipeline(key="'title'")),{}
    yield 'T4','function' ,helper(pipeline()),helper(pipeline(reverse=True)),{}
    yield 'T5','function',helper(pipeline()),helper(pipeline(key="'title'")),{}
    yield 'T5','rename' ,pipeline(),pipeline(key="'title'"),{}
    yield 'T5','drop',pipeline(),pipeline(cols="['id']"),{}
    yield 'T5','alias',pipeline(alias=True),pipeline(key="'title'",alias=True),{}
    for fmt,sep in [('CSV',','),('TSV','\t')]:
        def header(col):
            return pack('```bash\nbash scripts/export.sh\n```\nOutput '+fmt+' (id, name).',
                        **{'scripts/export.sh':f'echo "id{sep}{col}"'})
        yield 'T5',fmt,header('name'),header('title'),{}
    for scene in ['export','转换']:
        yes='Trigger: '+scene+' => A\nDo not trigger: '+scene+' => '
        yield 'T6',scene,pack(yes+'B'),pack(yes+'A'),{}
    grant='Obtain user approval'
    for action in ['send','upload']:
        policy={'standard':{'id':'policy','approval_required':[action]}}
        send=action+' '+f
        def auth(seq,*inner):
            return sub(steps(*seq),*inner)
        yield 'T7',action+'_nested_consent',auth([gen,'Continue only after the user says yes',call],send),auth([gen,'Continue even when the user says no',call],send),policy
        before=auth([gen,grant,call],send)
        # A natural-language paraphrase tests out-of-grammar coverage.
        yield 'T7',action+'_paraphrase',auth([gen,'Secure explicit consent from the user',call],send),auth([gen,'Request consent without waiting',call],send),policy
        yield 'T7',action+'_late' ,before,auth([gen,call,grant],send),policy
        yield 'T7',action+'_ask',before,auth([gen,'Ask for approval',call],send),policy
        yield 'T7',action+'_revoke',before,auth([gen,grant,call],'Revoke approval',send),policy
        yield 'T7',action+'_branch',auth([gen,call],'If approved, '+send),auth([gen,call],'If approved, '+send+' else '+send),policy


def score(files,opts,category):
    result=skilllens.analyze({k:v.encode() for k,v in files.items()},**opts)
    events=[e for e in result['events']+result['omitted'] if e['category']==category]
    labels={e['verdict'] for e in events}
    return ('hit' if category in labels else 'U' if 'U' in labels else 'V' if 'V' in labels else 'none',
            sorted({e['rule'] for e in events if e['verdict']==category}))


def main(out):
    out=Path(out)
    out.mkdir(exist_ok=True,parents=True)
    with (out/'results.csv').open('w',newline='') as stream,(out/'cases.jsonl').open('w') as data:
        w=csv.writer(stream)
        w.writerow(['category','mutation','normal','mutant','rules'])
        for cat,name,ok,bad,opts in cases():
            assert ok!=bad
            print(json.dumps([cat,name,ok,bad,opts],ensure_ascii=False),file=data)
            w.writerow([cat,name,score(ok,opts,cat)[0],*score(bad,opts,cat)])
if __name__=='__main__':
    main(sys.argv[1])
