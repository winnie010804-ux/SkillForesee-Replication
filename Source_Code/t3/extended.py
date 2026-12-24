"""Static argparse reconstruction. No sample code is imported or run."""
import argparse as ap, ast, contextlib, io, re, shlex
from cli_contract import Unknown,need,words

def tokens(cmd):
    # Allow quoted JSON or quoted punctuation, never expansion or redirection.
    try: return words(cmd)[2:]
    except Unknown: pass
    need(not re.search(r'[\x60$\\\n<>]|\.\.\.|…',cmd),'template')
    stripped=re.sub(r"""'[^']*'|"[^"]*" """.strip(),'Q',cmd)
    need(not re.search(r"""[|;&*?{}\[\]"'()]""",stripped),'template')
    try:return shlex.split(cmd,comments=True)[2:]
    except ValueError:raise Unknown('shell')

def literal(n):
    try: return ast.literal_eval(n)
    except (TypeError,ValueError): raise Unknown('nonliteral')
def simple(n):
    need(isinstance(n,ast.Name),'variable')
    return n.id

def choices(n,tree):
    if isinstance(n,(ast.Call,ast.ListComp)):
        from evidence import project
        try:return project(n,tree)
        except Unknown:
            if not (isinstance(n,ast.Call) and ast.unparse(n.func)=="sorted"):raise
    if isinstance(n,ast.Call) and ast.unparse(n.func)=='sorted' and len(n.args)==1 and not n.keywords:
        return sorted(choices(n.args[0],tree))
    if isinstance(n,ast.Name):
        nodes=[a for a in tree.body if isinstance(a,ast.Assign) and len(a.targets)==1 and getattr(a.targets[0],'id',None)==n.id]
        need(len(nodes)==1 and nodes[0].lineno<n.lineno,'constant')
        need(sum(isinstance(a,ast.Name) and a.id==n.id and isinstance(a.ctx,ast.Store) for a in ast.walk(tree))==1,'mutable')
        for a in ast.walk(tree):
            if isinstance(a,ast.Attribute) and getattr(a.value,'id',None)==n.id:
                need(a.attr in ('get','keys','items','values'),'mutable')
            if isinstance(a,ast.Subscript) and getattr(a.value,'id',None)==n.id:
                need(isinstance(a.ctx,ast.Load),'mutable')
        n=nodes[0].value
    if isinstance(n,ast.Dict):return [literal(k) for k in n.keys]
    return literal(n)

def argument(obj,c,tree):
    a=[literal(n) for n in c.args]
    need(a and all(type(x)==str and re.fullmatch(r'-{0,2}[\w.-]+',x) for x in a),'name')
    kw={}
    for k in c.keywords:
        key=k.arg
        if key in ('default','help','metavar'):continue
        if key=='type':
            fn={'float':float,'str':str,'Path':str,'pathlib.Path':str,'int':int}.get(ast.unparse(k.value))
            need(fn,'type')
            kw[key]=fn
        elif key=='action' and ast.unparse(k.value)=='argparse.BooleanOptionalAction':
            kw[key]=ap.BooleanOptionalAction
        else:
            need(key in ('action','required','choices','dest','nargs'),'argument_setting')
            v=choices(k.value,tree) if key=='choices' else literal(k.value)
            if key=='action':need(v in ('store','append','store_true','store_false','count'),'action')
            if key=='choices':need(isinstance(v,(list,tuple)) and all(type(i) in (str,float,int) for i in v),'choices')
            if key=='nargs':need(v in ('+','*','?') or type(v)==int and 1<=v<=100,'arity')
            if key=='required':need(type(v)==bool,'required')
            if key=='dest':need(type(v)==str and not v.startswith('__'),'dest')
            kw[key]=v
    obj.add_argument(*a,**kw)

def build(raw):
    tree=ast.parse(raw)
    need(any((isinstance(n,ast.Import) and any(x.name=='argparse' and not x.asname for x in n.names)) or
             (isinstance(n,ast.ImportFrom) and n.module=='argparse' and any(x.name=='ArgumentParser' for x in n.names)) for n in ast.walk(tree)),'import')
    parents={c:n for n in ast.walk(tree) for c in ast.iter_child_nodes(n)}
    functions={f.name:f for f in tree.body if isinstance(f,ast.FunctionDef)}
    calls=[n for n in ast.walk(tree) if isinstance(n,ast.Call)]
    initial=[n for n in calls if ast.unparse(n.func) in ('argparse.ArgumentParser','ArgumentParser')]
    need(len(initial)==1,'multiple_parsers')
    start=initial[0]
    need(not start.args and all(k.arg in ('prog','description','epilog','formatter_class','usage') for k in start.keywords),'parser_settings')
    assign=parents[start]
    need(isinstance(assign,ast.Assign) and len(assign.targets)==1,'constructor')
    root=simple(assign.targets[0])
    scope=parents[assign]
    need(isinstance(scope,(ast.Module,ast.FunctionDef,ast.AsyncFunctionDef,ast.If)),'scope')
    parse=[n for n in calls if isinstance(n.func,ast.Attribute) and n.func.attr in ('parse_args','parse_known_args','parse_intermixed_args')]
    if len(parse)>1:
        # Ignore later literal help invocations only after a direct CLI parse.
        primary=min(parse,key=lambda x:x.lineno)
        if not primary.args and not primary.keywords and all(c is primary or (c.lineno>primary.lineno and ast.unparse(c.func)==ast.unparse(primary.func) and len(c.args)==1 and not c.keywords and isinstance(c.args[0],ast.List) and all(isinstance(v,ast.Constant) and type(v.value)==str for v in c.args[0].elts) and c.args[0].elts and c.args[0].elts[-1].value=="--help" and isinstance(parents[c],ast.Expr)) for c in parse):parse=[primary]
    need(len(parse)==1 and parse[0].func.attr=='parse_args','entry')
    end=parse[0];owner=simple(end.func.value)
    need(not end.keywords and (not end.args or len(end.args)==1 and ast.unparse(end.args[0]) in ('argv','sys.argv[1:]')),'argv')
    if 'sys.argv' in raw:
        for n in ast.walk(tree):
            if isinstance(n,ast.Attribute) and ast.unparse(n)=='sys.argv':
                p=parents[n]
                need(not isinstance(n.ctx,ast.Store) and not (isinstance(p,ast.Attribute) and p.attr in ('pop','remove','insert','append','extend')),'argv_mutation')
    stmt=parents[end]
    need(isinstance(stmt,(ast.Assign,ast.Return,ast.AnnAssign)),'parse_call')
    outer=parents[stmt]
    need(isinstance(outer,(ast.Module,ast.FunctionDef,ast.AsyncFunctionDef,ast.If)) and stmt in outer.body,'entry_scope')
    if end.args and ast.unparse(end.args[0])=='argv':
        need(isinstance(outer,ast.FunctionDef) and 'argv' in [a.arg for a in outer.args.args],'argv_param')
        need(not any(isinstance(n,ast.Name) and isinstance(n.ctx,ast.Store) and n.id=='argv' and n.lineno<end.lineno for n in ast.walk(outer)),'argv_rewrite')
    if outer is scope:
        need(root==owner and assign.lineno<stmt.lineno,'sequence')
        stop=stmt
    else:
        need(isinstance(scope,ast.FunctionDef) and not scope.args.args,'factory')
        stop=scope.body[-1]
        need(isinstance(stop,ast.Return) and simple(stop.value)==root,'factory_result')
        prev=outer.body[outer.body.index(stmt)-1]
        need(isinstance(prev,ast.Assign) and len(prev.targets)==1 and simple(prev.targets[0])==owner and ast.unparse(prev.value)==scope.name+'()','factory_use')
    parser=ap.ArgumentParser(prog='skill')
    def populate(body,env,helper=False):
        for st in body:
            if isinstance(st,ast.Expr) and isinstance(st.value,ast.Constant):continue
            need(isinstance(st,(ast.Expr,ast.Assign)) and isinstance(st.value,ast.Call),'nonlinear')
            c=st.value
            if isinstance(c.func,ast.Name):
                need(not helper and c.func.id in functions and len(c.args)==1 and not c.keywords and isinstance(st,ast.Expr),'helper')
                f=functions[c.func.id];need(len(f.args.args)==1 and not f.decorator_list,'helper_signature')
                populate(f.body,{f.args.args[0].arg:env[simple(c.args[0])]},True)
                continue
            need(isinstance(c.func,ast.Attribute),'chained')
            v=c.func.value
            if isinstance(v,ast.Call):
                need(isinstance(v.func,ast.Attribute) and v.func.attr=='add_parser' and len(v.args)==1 and
                     all(x.arg in ('help','description','formatter_class') for x in v.keywords),'chain')
                token=literal(v.args[0])
                need(isinstance(token,str) and re.fullmatch(r'[\w.-]+',token),'command')
                obj=env[simple(v.func.value)].add_parser(token)
            else:obj=env[simple(v)]
            attr=c.func.attr
            if attr=='add_argument':
                need(isinstance(st,ast.Expr),'arg_assignment')
                argument(obj,c,tree);continue
            if attr=='set_defaults':
                need(not c.args and all(k.arg in ('func','handler','callback') for k in c.keywords),'defaults')
                continue
            keys={k.arg:k.value for k in c.keywords}
            need(set(keys)<=set('description dest help title metavar required formatter_class prog epilog'.split()),'options')
            req=literal(keys['required']) if 'required' in keys else False
            need(type(req)==bool,'group_required')
            if attr=='add_subparsers' and not c.args:
                item=obj.add_subparsers(required=req)
            elif attr=='add_parser' and len(c.args)==1:
                name=literal(c.args[0]);need(isinstance(name,str) and re.fullmatch(r'[\w.-]+',name),'subcommand')
                item=obj.add_parser(name)
            elif attr=='add_mutually_exclusive_group' and not c.args:
                item=obj.add_mutually_exclusive_group(required=req)
            elif attr=='add_argument_group':
                item=obj.add_argument_group('options')
            else: raise Unknown('method')
            if isinstance(st,ast.Assign):
                need(len(st.targets)==1,'targets')
                env[simple(st.targets[0])]=item
    populate(scope.body[scope.body.index(assign)+1:scope.body.index(stop)],{root:parser})
    return parser

def check(p,args):
    # Only syntax of explicitly supplied arguments. No evaluation of defaults.
    need(not any(x in ('--help','-h') for x in args),'help')
    e=io.StringIO()
    with contextlib.redirect_stdout(io.StringIO()),contextlib.redirect_stderr(e):
        try: p.parse_args(args);return 'V',''
        except SystemExit as ex:
            need(ex.code==2,'help')
            return 'I', e.getvalue().strip().splitlines()[-1].split('error: ')[-1]
