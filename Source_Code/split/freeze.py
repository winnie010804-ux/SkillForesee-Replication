"""Build a deterministic repository-level evaluation manifest without detector output."""
from blocks import rows,sha,Path,Counter,json
from development import repo,tokens
import csv,subprocess,sys,tempfile,os,gzip,hashlib
def write(file,cols,records):
    with open(file,'w',newline='',encoding='utf-8') as f:
        w=csv.writer(f,lineterminator='\n');w.writerow(cols.split());w.writerows(records)
def digest(path):
    with open(path,'rb') as f:return hashlib.file_digest(f,'sha256').hexdigest()
def build():
    assert __debug__
    plan=json.load(open('plan.json'))
    assert digest('plan.json')=='6c82812d884d7f4bab15a68ac9be9d8fa0a83f5ba3db680add12cbedaff5d89c'
    dev=set(Path('dev_repositories.txt').read_text().split())
    blobs=set(Path('dev_blobs.txt').read_text().split())
    norm={sha(l.split(b'\t',1)[1].rstrip(b'\n')) for l in open('dev.norm','rb')}
    assert len(dev)>11841 and len(blobs)>=13000
    stats={'development':json.load(open('dev.json')),'plan_sha256':digest('plan.json'),'blocks':[]}
    candidates=[];seen=set();rs=set();picked=set();bad=Counter()
    for i,(start,end) in enumerate(plan['blocks']):
        buf=Path('block'+str(i)).read_bytes()
        assert len(buf)==end-start+1
        c=Counter()
        for rid,r,path,b,body in rows(buf,start,c):
            h=repo(r);rs.add(h)
            if h in dev:bad['repository']+=1;continue
            if b in blobs:bad['blob']+=1;continue
            s=tokens(body);sig=sha(s.encode())
            if not s or sig in norm:bad['normalized']+=1;continue
            rank=sha((plan['seed']+'/'+b).encode())
            candidates.append((rank,b,h,sig,i,rid,sha(path.encode()),s,body))
        stats['blocks'].append(dict(block=i,sha256=sha(buf),**c))
    stats['source_repositories']=len(rs)
    arr={}
    with open('candidate.norm','w') as f:
        for rec in sorted(candidates):
            rank,b,h,sig,i,rid,p,s,body=rec
            if h in picked:bad['one_per_repo']+=1;continue
            if sig in seen:bad['repeated_content']+=1;continue
            seen.add(sig);picked.add(h);arr[b]=rec
            print(b,s,sep='\t',file=f)
    def join(exe):return dict(l.split() for l in subprocess.check_output(['./'+exe],text=True).splitlines())
    decision=join('near')
    assert decision.keys()==arr.keys() and set(decision.values())<={'1','0'}
    test=[];hold=[]
    for b,rec in arr.items():
        rank,b,h,sig,i,rid,p,s,body=rec
        if decision[b]=='1':bad['near_duplicate']+=1;continue
        test.append((h,b,sig,p,i,rid))
        hold.append((b,s))
    assert len({x[0] for x in test})==len({x[1] for x in test})==len({x[2] for x in test})==len(test)>0
    assert not (dev&{x[0] for x in test} or blobs&{x[1] for x in test} or norm&{x[2] for x in test})
    assert len(test)+sum(bad.values())==sum(x['intact'] for x in stats['blocks'])
    with open('candidate.norm','w') as f:
        for b,s in reversed(hold):print(b,s,sep='\t',file=f)
    cross=join('near2')
    assert len(cross)==len(test) and set(cross.values())=={'0'}
    write('holdout.csv','repository_sha256 git_blob normalized_sha256 path_sha256 block sqlite_rowid',test)
    stats.update(dict(exclusions=bad,holdout=len(test),holdout_by_block=Counter(t[4] for t in test),overlap=dict(repositories=0,git_blobs=0,normalized=0,jaccard_ge_080=0),status='sealed_unscored',digests={n:digest(n) for n in ['holdout.csv','dev.norm','dev_repositories.txt','dev_blobs.txt','dev_scripts.txt']}))
    js=json.dumps(stats,indent=2,sort_keys=True)
    Path('audit.json').write_text(js+'\n');print(js)
if __name__=='__main__':build()
