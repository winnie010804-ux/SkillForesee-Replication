from forwarding import forwarded,finite,positional,help_request
import ast,base64,sqlite3,shlex,itertools
from evaluate import *

from evidence import SLOT
from extended import ap

def linked(raw,lookup):
    tree=ast.parse(raw)
    used=set()
    for node in ast.walk(tree):
        if isinstance(node,ast.keyword) and node.arg=='choices':
            used.update(x.id for x in ast.walk(node.value) if isinstance(x,ast.Name))
    additions=[]
    for node in tree.body:
        if not isinstance(node,ast.ImportFrom) or node.level or not node.module or '.' in node.module:continue
        for item in node.names:
            key=item.asname or item.name
            if key not in used:continue
            source=lookup(node.module+'.py')
            if not source:continue
            body=ast.parse(source)
            defs=[x for x in body.body if isinstance(x,(ast.Assign,ast.AnnAssign)) and isinstance(x.value,ast.Dict) and
                  getattr(x.target if isinstance(x,ast.AnnAssign) else x.targets[0],'id',None)==item.name]
            need(len(defs)==1 and len([x for x in ast.walk(body) if isinstance(x,ast.Name) and x.id==item.name and isinstance(x.ctx,ast.Store)])==1,'ambiguous')
            parents={c:x for x in ast.walk(body) for c in ast.iter_child_nodes(x)}
            for x,p in parents.items():
                if isinstance(x,ast.Name) and x.id==item.name and isinstance(x.ctx,ast.Load):
                    need(isinstance(p,ast.Attribute) and p.attr in ('get','keys','items','values') or isinstance(p,ast.Subscript) and isinstance(p.ctx,ast.Load),'escape')
            keys=defs[0].value.keys
            need(keys and all(isinstance(k,ast.Constant) and type(k.value)==str for k in keys),'dynamic_keys')
            need(len([a for a in ast.walk(tree) if isinstance(a,ast.alias) and (a.asname or a.name)==key])==1,"duplicate")
            item.name="__sf_linked_"+key; item.asname=None
            additions.append(key+'='+repr(dict.fromkeys(k.value for k in keys)))
    need(additions,'no_binding')
    return "\n".join(additions+[ast.unparse(tree)])

def variants(cmd):
    # Only standalone optional long-option groups, never nested.
    cmd=re.sub(r'\s+(?:>>?|<)\s+[\w./-]+\s*$','',cmd)
    yield from finite(cmd)

def symbolic(p,line):
    # Variable tokens remain non-option strings. Refuse any value-sensitive sink.
    need('SFVALUE' not in line,'marker')
    masked=SLOT.sub('SFVALUE',line)
    masked=re.sub(r'\{[\w-]+\}','SFVALUE',masked)
    need(not re.search(r'[<>|;&`$*?{}()\[\]\\\n#]|…',masked),'shell')
    masked=masked.replace('...','SFVALUE')
    a=tokens(masked)
    need(not any(x.startswith('-') and 'SFVALUE' in x for x in a),'option')
    variable=[x for x in a if 'SFVALUE' in x]
    need(check(p,a)[0]=='V' and test(p,a)=='V','mismatch')
    bad=a+['--sf-invalid-917']
    need(check(p,bad)[0]=='I' and test(p,bad)=='I','mutation')
    if not variable:return False
    def actions(parser):
        for act in parser._actions:
            yield act
            if isinstance(act,ap._SubParsersAction):
                for child in act.choices.values():yield from actions(child)
    all_actions=list(actions(p))
    ns=vars(p.parse_args(a))
    found=[]
    for k,v in ns.items():
        for val in v if isinstance(v,list) else [v]:
            if isinstance(val,str) and 'SFVALUE' in val:
                sinks=[x for x in all_actions if x.dest==k]
                need(sinks and all(isinstance(x,(ap._StoreAction,ap._AppendAction)) and x.type in (None,str) and x.choices is None for x in sinks),'sensitive')
                found.append(val)
    need(Counter(found)==Counter(variable),'lost')
    return True

def decide(s,cmd,t,lookup):
    if not s:return 'U','missing'
    state,why=extend(s,cmd,t)
    if why=="help":return help_request(model(s),cmd)
    if why=="no_declarations" and "sys.argv" in s and "subprocess.run" not in s:
        try:return positional(s,cmd)
        except Unknown:pass
    if why=='no_declarations' and 'subprocess.run' in s and 'sys.argv' in s:
        target,sub=forwarded(s,cmd)
        child=lookup(target)
        need(child,'absent_target')
        result,reason=extend(child,sub,t)
        return result,'forward_'+reason
    if why=='mapping':
        s=linked(s,lookup)
        state,why=extend(s,cmd,t)
        if state!='U':return state,'imported_keys'
    if why!='template':return state,why
    vs=list(variants(cmd))
    if len(vs)==1 and vs[0]!=cmd:
        state,why=extend(s,vs[0],t)
        if state!='U':return state,'redirection'
    if all(extend(s,v,t)[0]=='V' for v in vs):return 'V','finite'
    flags=[symbolic(model(s),v) for v in vs]
    return ('U','symbolic') if any(flags) else ('V','all_branches')

