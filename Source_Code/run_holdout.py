import sys,json,csv,hashlib
from pathlib import Path
from collections import Counter
home=Path(__file__).resolve().parent
sys.path.insert(0,str(home/'split'))
from blocks import rows,sha
from development import repo,tokens
from t3.extract_calls import blocks,CLI
arm=sys.argv[1]
assert arm in ('base','current')
sys.path.insert(0,str(home/'engines'/arm))
import skilllens
assert __debug__
root=home.parent/'Research_Data/split'
source=Path(sys.argv[2])
dest=home.parent/'reproduced/holdout'
dest.mkdir(exist_ok=True,parents=True)
assert sha((root/'holdout.csv').read_bytes())=='27202b6dfe2824ee5fde916a4a88aa79f2ffea561f22d41771c358b6c51a8cf1'
data=list(csv.DictReader(open(root/'holdout.csv')))
lookup={(int(r['block']),int(r['sqlite_rowid'])):i for i,r in enumerate(data)}
audit=json.load(open(root/'audit.json'))
def project(e):
    return [e['category'],e['verdict'],e['rule'],e['evidence'][0]['line']]
with (dest/(arm+'.jsonl')).open('w') as out:
    for i,(start,end) in enumerate(json.load(open(root/'plan.json'))['blocks']):
        if source.is_dir():buf=(source/('block'+str(i))).read_bytes()
        else:
            with source.open('rb') as f:f.seek(start);buf=f.read(end-start+1)
        assert sha(buf)==audit['blocks'][i]['sha256']
        for rid,slug,path,b,body in rows(buf,start,Counter()):
            idx=lookup.pop((i,rid),None)
            if idx is None:continue
            r=data[idx]
            assert (b,repo(slug),sha(tokens(body).encode()),sha(path.encode()))==(r['git_blob'],r['repository_sha256'],r['normalized_sha256'],r['path_sha256'])
            d=dict(id=idx,events=[],calls=[],policy=[])
            files={'SKILL.md':body.encode()}
            try:
                d['calls']=[[a,z,sha(cmd.encode())] for block in blocks(body) for a,z,cmd in block if CLI.match(cmd)]
                res=skilllens.analyze(files,complete=False,fresh=False)
                d['events']=[project(e) for e in res['events']+res['omitted']]
                d['policy']=[project(e) for e in skilllens.check_authorization(files,'read-only')]
            except Exception as e:d['error']=type(e).__name__
            print(json.dumps(d,separators=(',',':')),file=out)
assert not lookup

def keyed(path):
    rows=list(map(json.loads,path.open()))
    assert len(rows)==6322
    return {x['id']:x for x in rows}
assert keyed(dest/(arm+'.jsonl'))==keyed(home.parent/'Experimental_Results/holdout'/(arm+'.jsonl'))
print('PASS',arm,'6322 document projections')
