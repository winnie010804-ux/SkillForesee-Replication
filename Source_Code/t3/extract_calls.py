import sqlite3,json,sys,re,hashlib
from pathlib import Path
from markdown_it import MarkdownIt
MD=MarkdownIt('commonmark')
CLI=re.compile(r'^(?:python3?)[ \t]+(?:\./)?(scripts/[\w./-]+\.py)(?:[ \t]|$)')
FRONT=re.compile(r'\A\ufeff?---[ \t]*\r?\n(.*?)^---[ \t]*\r?$',re.M|re.S)
def blocks(text):
    if not ('scripts/' in text or 'git commit' in text): return
    for token in MD.parse(text):
        if token.type!='fence' or token.info.strip().lower() not in ('','bash','sh','shell','zsh','console','terminal'): continue
        start=token.map[0]+2
        partial=''
        rows=[]
        for i,raw in enumerate(token.content.split('\n'),start):
            line=raw.strip()
            if not partial: first=i
            if line.endswith('\\'):
                partial+=line[:-1]+' '
                continue
            line=(partial+line).strip().removeprefix('$ ').strip()
            partial=''
            if line and not line.startswith('#'):
                rows.append((first,i,line))
        yield rows

def load(db,baseline):
    if hashlib.sha256(Path(db).read_bytes()).hexdigest()!='683888c923a51952fb66f83f21351ed5bf1127ddddf380e517592ae27c367658':raise ValueError('Wrong official snapshot')
    con=sqlite3.connect(Path(db).resolve().as_uri()+'?mode=ro',uri=True)
    rows=[json.loads(l) for l in open(baseline) if json.loads(l)['category']=='T3']
    assert len(rows)==1583
    cache={}
    for r in rows:
        s=r['blob']
        if s not in cache:
            text,repo,p=con.execute('select content,repo_full_name,path from artifacts where file_sha=? and dedup_primary=1',(s,)).fetchone()
            cache[s]=repo,p,text,{a:(b,cmd) for block in blocks(text) for a,b,cmd in block if CLI.match(cmd)}
        repo,p,text,lines=cache[s]
        end,cmd=lines.pop(r['line'])
        assert end==r['end'] and hashlib.sha256(repo.strip().casefold().encode()).hexdigest()==r['repo']
        path=CLI.match(cmd)[1]
        sib=con.execute("select entry_sha,content from artifact_siblings where repo_full_name=? and artifact_path=? and entry_name=? and entry_type='file'",(repo,p,path)).fetchall()
        assert len(sib)<=1
        if sib and sib[0][1]:
            sha,raw=sib[0];buf=raw.encode()
            assert hashlib.sha1(b'blob %d\0'%len(buf)+buf).hexdigest()==sha==r['script']
        else:
            raw=None
            assert r['reason']=='unavailable_script'
        yield r,cmd,raw,text
    assert not any(x[3] for x in cache.values())
    con.close()
