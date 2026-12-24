import ast, re, argparse, io, contextlib
from cli_contract import words, reference
def reference_direct(script,argv):
    """Second contract reading for reviewed scripts. Copy only inert argument literals."""
    tree=ast.parse(script)
    assert any(isinstance(x,ast.Import) and any(a.name=='argparse' and not a.asname for a in x.names) for x in ast.walk(tree))
    assert 'sys.argv' not in script
    calls=sorted((n for n in ast.walk(tree) if isinstance(n,ast.Call) and isinstance(n.func,ast.Attribute)
                  and isinstance(n.func.value,ast.Name) and n.func.value.id=='parser'),key=lambda n:n.lineno)
    parser=argparse.ArgumentParser(prog='independent')
    declarations={}
    for call in calls:
        if call.func.attr=='parse_args':break
        assert call.func.attr=='add_argument'
        opts=[ast.literal_eval(a) for a in call.args]
        kw={}
        for a in call.keywords:
            if a.arg in ('help','metavar'): continue
            if a.arg=='type':
                kw['type']={'str':str,'float':float,'int':int,'Path':str,'pathlib.Path':str}[ast.unparse(a.value)]
            else:kw[a.arg]=ast.literal_eval(a.value)
        parser.add_argument(*opts,**kw)
        for k in opts:declarations[k]=call.lineno
    with contextlib.redirect_stderr(io.StringIO()):
        try:
            parser.parse_args(argv)
            status='V'
        except SystemExit as error:
            assert error.code==2
            status='I'
    return status,declarations,call.lineno

def variant(argv,bad):
    # Only a syntax witness. Arbitrary values here do not preserve the purpose of a command.
    if '--threshold' in argv:
        assert argv[-1]=='100ms'
        return argv[:-1]+['100','--uri','fixture.invalid']
    if '--types' in argv:return ['--type','Organization',*argv[2:]]
    if '--profiles' in argv:return ['stats']
    if '--analyze' in argv:return ['fixture']
    takes_value={'--style','--output','--report'}
    alt=[]
    skip=False
    for a in argv:
        if skip:skip=False;continue
        key=a.partition('=')[0]
        if key in bad:
            skip=key in takes_value and '=' not in a
        else:alt.append(a)
    return alt

