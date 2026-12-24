"""Conservative static projections of literal sets and template arguments."""
import ast, re, shlex
from cli_contract import need, Unknown
from extended import check
from crosscheck import test

def project(n, tree):
    if isinstance(n, ast.Call) and isinstance(n.func, ast.Name) and n.func.id in ('list','sorted','tuple'):
        need(len(n.args)==1 and not n.keywords,'wrapper')
        need(not any(getattr(x,'name',None)==n.func.id or
                     isinstance(x,ast.Name) and x.id==n.func.id and isinstance(x.ctx,ast.Store)
                     or getattr(x,'arg',None)==n.func.id for x in ast.walk(tree)), 'shadow')
        return project(n.args[0],tree)
    if isinstance(n,ast.Call) and isinstance(n.func,ast.Attribute) and n.func.attr=='keys':
        need(not n.args and not n.keywords and isinstance(n.func.value,ast.Name),'keys')
        name=n.func.value.id
        defs=[x for x in tree.body if isinstance(x,ast.Assign) and len(x.targets)==1
              and getattr(x.targets[0],'id',None)==name and x.lineno<n.lineno]
        need(len(defs)==1 and isinstance(defs[0].value,ast.Dict),'mapping')
        parents={c:x for x in ast.walk(tree) for c in ast.iter_child_nodes(x)}
        for x in parents:
            need(getattr(x,'arg',None)!=name and getattr(x,'name',None)!=name,'shadow')
            if not isinstance(x,ast.Name) or x.id!=name or x is defs[0].targets[0]:continue
            p=parents[x]
            need(isinstance(x.ctx,ast.Load) and (
                isinstance(p,ast.Attribute) and p.attr in ('keys','get','values','items')
                or isinstance(p,ast.Subscript) and isinstance(p.ctx,ast.Load)
                or isinstance(p,ast.Compare) and x in p.comparators
                or isinstance(p,ast.For) and p.iter is x),'mapping_escape')
        keys=defs[0].value.keys
        need(keys and all(isinstance(k,ast.Constant) and type(k.value)==str for k in keys),'keys')
        return list(dict.fromkeys(k.value for k in keys))
    if isinstance(n,ast.ListComp) and len(n.generators)==1:
        g=n.generators[0]
        need(not g.ifs and not g.is_async and isinstance(g.iter,ast.Name) and isinstance(g.target,ast.Name)
             and isinstance(n.elt,ast.Attribute) and n.elt.attr=='value'
             and getattr(n.elt.value,'id',None)==g.target.id,'enum')
        name=g.iter.id
        classes=[x for x in tree.body if isinstance(x,ast.ClassDef) and x.name==name]
        need(len(classes)==1 and any(isinstance(x,ast.ImportFrom) and x.module=='enum'
             and any(i.name=='Enum' and not i.asname for i in x.names) for x in tree.body),'enum')
        c=classes[0]
        need(c.lineno<n.lineno and not c.decorator_list and not c.keywords and
             [ast.unparse(b) for b in c.bases]==['Enum'],'enum')
        need(not any(isinstance(x,ast.Name) and x.id in (name,'Enum') and isinstance(x.ctx,ast.Store)
                     or getattr(x,'arg',None)==name for x in ast.walk(tree)),'shadow')
        vals=[]
        for x in c.body:
            if isinstance(x,ast.Expr) and isinstance(x.value,ast.Constant):continue
            need(isinstance(x,ast.Assign) and len(x.targets)==1 and isinstance(x.targets[0],ast.Name)
                 and not x.targets[0].id.startswith('_') and isinstance(x.value,ast.Constant)
                 and type(x.value.value)==str,'enum')
            vals.append(x.value.value)
        need(vals,'enum')
        return vals
    raise Unknown('nonliteral')

SLOT=re.compile(r'<[\w./:-]+>|\$\{[A-Za-z_]\w*\}|\$[A-Za-z_]\w*')
def partial(parser,cmd):
    # Two concrete witnesses under an explicit single-token substitution assumption.
    need(SLOT.search(cmd) and 'SF_SLOT' not in cmd,'slot')
    masked=SLOT.sub('SF_SLOT',cmd)
    need(not re.search(r'[<>|;&`$*?{}()\[\]\\\n#]|\.\.\.|…',masked),'shell')
    try: args=shlex.split(masked)[2:]
    except ValueError:raise Unknown('shell')
    need(any('SF_SLOT' in a for a in args) and
         all(not a.startswith('-') for a in args if 'SF_SLOT' in a),'dynamic_option')
    for value in ('sample','17'):
        argv=[a.replace('SF_SLOT',value) for a in args]
        need(check(parser,argv)[0]=='V' and test(parser,argv)=='V','witness')
        bad=argv+['--sf-invalid-917']
        need(check(parser,bad)[0]=='I' and test(parser,bad)=='I','control')
    return sum('SF_SLOT' in a for a in args)
