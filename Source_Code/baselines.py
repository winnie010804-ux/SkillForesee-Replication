"""Static package baselines and literal option check."""
import ast, csv, json, posixpath, re, shlex
from pathlib import Path
from auditor import scan
from scripts.run_e2a import predict,packets,headers
from markdown_it import MarkdownIt
import skilllens
out=Path(__file__).resolve().parent
md=MarkdownIt('commonmark')
def flags(src,cmd):
    try:
        tokens=shlex.split(cmd,comments=True)[2:]
        tree=ast.parse(src)
    except (SyntaxError,ValueError,RecursionError):return 'U'
    # Match literal option names; do not infer behavior of arbitrary code.
    opts={'-h','--help'}
    seen=False
    for n in ast.walk(tree):
        if isinstance(n,ast.Call) and getattr(n.func,'attr',None)=='add_argument':
            seen=True
            for a in n.args:
                if not isinstance(a,ast.Constant) or not isinstance(a.value,str):return 'U'
                if a.value.startswith('-'):opts.add(a.value)
    if not seen:return 'U'
    given=set()
    for a in tokens:
        if a=='--':break
        if re.fullmatch(r'--?[a-zA-Z][\w-]*(?:=.*)?',a):given.add(a.split('=',1)[0])
    return 'unknown_option' if given-opts else 'names_match' if given else 'U'

def baselines(files,directory):
    text=files['SKILL.md'].decode('utf-8-sig')
    basic={'T1'} if scan.header_state(text)[0]=='T1' else set()
    fmt=basic|{v['category'] for v in headers(files,'SKILL.md',directory or None)}
    paths=set()
    for line in text.splitlines():
        for kind,name in scan.references(line):
            name=posixpath.normpath(name)
            if name.startswith(('/','../')) or name=='..':continue
            if name not in files and not any(f.startswith(name+'/') for f in files):paths.add(name)
    b1=fmt|({'T2'} if paths else set())
    bad=False
    for block in md.parse(text):
        if block.type!='fence':continue
        for line in block.content.replace('\\\n',' ').splitlines():
            line=line.strip().removeprefix('$ ').strip()
            m=re.match(r'python3?\s+(?:\./)?(scripts/[\w./-]+\.py)(?:\s|$)',line)
            if m and m[1] in files:
                bad |= flags(files[m[1]],line)=='unknown_option'
    return {'B0':basic,'B1':b1,'B2':b1|({'T3'} if bad else set())}

