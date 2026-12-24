import ast,re,shlex,itertools
from cli_contract import need
from extended import tokens

def forwarded(s,cmd):
    tree=ast.parse(s)
    main,=[f for f in tree.body if isinstance(f,ast.FunctionDef) and f.name=='main']
    need(not main.decorator_list and any(isinstance(st,ast.If) and ast.unparse(st.test)=="__name__ == '__main__'" and ast.unparse(st.body[0])=='main()' for st in tree.body),'main')
    assignments={ast.unparse(st.targets[0]):ast.unparse(st.value) for st in main.body if isinstance(st,ast.Assign)}
    for k,v in {'script_name':'sys.argv[1]','script_args':'sys.argv[2:]','skill_dir':'Path(__file__).parent.parent','script_path':"skill_dir / 'scripts' / script_name",'cmd':'[str(venv_python), str(script_path)] + script_args'}.items():
        need(assignments.get(k)==v,'flow')
    need(any(isinstance(n,ast.Call) and ast.unparse(n)=='subprocess.run(cmd)' for n in ast.walk(main)),'launch')
    for n in ast.walk(main):
        if isinstance(n,ast.Attribute) and getattr(n.value,"id",None) in ("cmd","script_args"):need(False,"mutation")
        if isinstance(n,ast.Subscript) and getattr(n.value,"id",None) in ("cmd","script_args"):need(False,"mutation")
        if isinstance(n,ast.Call) and any(getattr(a,"id",None) in ("cmd","script_args") for a in n.args):need(ast.unparse(n)=="subprocess.run(cmd)","escape")
    for var in ('cmd','script_args','script_path','skill_dir'):
        need(sum(isinstance(n,ast.Name) and n.id==var and isinstance(n.ctx,ast.Store) for n in ast.walk(main))==1,'rebound')
    for st in main.body:
        if isinstance(st,ast.If) and any(isinstance(n,ast.Name) and n.id=='script_name' and isinstance(n.ctx,ast.Store) for n in ast.walk(st)):
            need(ast.unparse(st.test) in ("script_name.startswith('scripts/')","not script_name.endswith('.py')") and not st.orelse,'rewrite')
    args=tokens(cmd)
    need(args and re.fullmatch(r'[\w-]+\.py',args[0]),'target')
    return args[0],shlex.join(['python','scripts/'+args[0],*args[1:]])

def finite(cmd):
    # Documentation metalanguage, no actual shell evaluation.
    group=r"""(?<!\S)\[(--[\w-]+(?: (?:[\w.,/<>:|-]+|"[^"\[\]]*"|'[^'\[\]]*'))?)\](?=\s|$)"""
    parts=re.split(group,cmd)
    need(len(parts)<=9,'many_groups')
    for mask in itertools.product([False,True],repeat=len(parts)//2):
        line=''.join(x for i,x in enumerate(parts) if i%2==0 or mask[i//2])
        pattern=r'(?<=[ =])([\w.-]+(?:\|[\w.-]+)+)(?=\s|$)'
        if not re.search(pattern,line):
            yield line
            continue
        need(not any(c in line for c in "'\""),'quoted')
        items=re.split(pattern,line)
        choices=[x.split('|') if i%2 else [x] for i,x in enumerate(items)]
        import math
        need(math.prod(map(len,choices))<=32,'many_values')
        for v in itertools.product(*choices):yield ''.join(v)

def positional(s,cmd):
    """Recover a contiguous prefix of defaulted positional strings."""
    tree=ast.parse(s)
    funcs=[f for f in tree.body if isinstance(f,ast.FunctionDef) and f.name=='main']
    need(len(funcs)==1 and not funcs[0].decorator_list and any(isinstance(st,ast.If) and ast.unparse(st.test)=="__name__ == '__main__'" and ast.unparse(st.body[0])=='main()' for st in tree.body),'entrypoint')
    refs={n for n in ast.walk(tree) if isinstance(n,ast.Attribute) and ast.unparse(n)=='sys.argv'}
    need(refs and any(isinstance(n,ast.Import) and any(x.name=='sys' and not x.asname for x in n.names) for n in ast.walk(tree)),'argv')
    i=0
    for st in funcs[0].body:
        if not isinstance(st,ast.Assign) or not isinstance(st.value,ast.IfExp):continue
        v=st.value
        i+=1
        need(ast.unparse(v.test)==f'len(sys.argv) > {i}' and ast.unparse(v.body)==f'sys.argv[{i}]' and isinstance(v.orelse,ast.Constant) and type(v.orelse.value)==str,'index')
        refs.difference_update(ast.walk(v))
    need(i and not refs,'extra_reads')
    args=tokens(re.sub(r'\s+>>?\s+[\w./-]+\s*$','',cmd))
    need(0<len(args)<=i and all(not x.startswith('-') for x in args),'arity')
    import argparse
    from extended import check
    from crosscheck import test
    p=argparse.ArgumentParser(add_help=False)
    for j in range(i):p.add_argument('arg'+str(j),nargs='?')
    need(check(p,args)[0]==test(p,args)=='V','positional')
    # Extra tokens may be ignored by the actual script. Do not predict rejection.
    return 'V','guarded_positions'

def help_request(p,cmd):
    import argparse,contextlib,io
    args=tokens(cmd)
    need(args in (['--help'],['-h']) and any(isinstance(a,argparse._HelpAction) and args[0] in a.option_strings for a in p._actions),'not_help')
    with contextlib.redirect_stdout(io.StringIO()),contextlib.redirect_stderr(io.StringIO()):
        try:p.parse_args(args)
        except SystemExit as e:
            need(e.code==0,'help_exit')
            return 'V','help_exit_zero'
    need(False,'no_exit')
