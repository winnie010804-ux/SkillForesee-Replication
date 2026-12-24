"""Verify the frozen split offline. Does not invoke the experimental detector."""
from pathlib import Path
import csv,sys,hashlib,json
from development import repo,tokens
from blocks import sha,rows,Counter
from freeze import digest
EXPECTED='27202b6dfe2824ee5fde916a4a88aa79f2ffea561f22d41771c358b6c51a8cf1'
def verify():
    assert __debug__
    import os
    if len(sys.argv)>1:sys.argv[1]=str(Path(sys.argv[1]).resolve())
    os.chdir(Path(__file__).resolve().parents[2]/'Research_Data/split')
    audit=json.loads(Path('audit.json').read_text())
    assert digest('holdout.csv')==EXPECTED
    assert digest('plan.json')==audit['plan_sha256']
    for file,h in audit['digests'].items():
        if file!='dev.norm' or Path(file).exists():assert digest(file)==h
    with open('holdout.csv') as f:
        data=list(csv.DictReader(f))
    assert len(data)==audit['holdout']==6322
    for col,excluded in [('repository_sha256','dev_repositories.txt'),('git_blob','dev_blobs.txt'),('normalized_sha256','dev_normalized.txt')]:
        keys={r[col] for r in data}
        assert len(keys)==len(data) and keys.isdisjoint(Path(excluded).read_text().split())
    print('PASS 6322 repositories, blobs and normalized texts disjoint from development lists.')
    if len(sys.argv)>1:
        src=Path(sys.argv[1]);plan=json.load(open('plan.json'))
        lookup={(int(r['block']),int(r['sqlite_rowid'])):r for r in data}
        for i,(start,end) in enumerate(plan['blocks']):
            if src.is_dir():buf=(src/('block'+str(i))).read_bytes()
            else:
                with src.open('rb') as f:f.seek(start);buf=f.read(end-start+1)
            assert sha(buf)==audit['blocks'][i]['sha256']
            for rid,slug,path,b,body in rows(buf,start,Counter()):
                r=lookup.pop((i,rid),None)
                if r is None:continue
                assert (r['git_blob'],r['repository_sha256'],r['normalized_sha256'],r['path_sha256'])==(b,repo(slug),sha(tokens(body).encode()),sha(path.encode()))
        assert not lookup
        print('PASS 4 block checksums, 6322 row IDs and document identities.')
if __name__=='__main__':verify()
