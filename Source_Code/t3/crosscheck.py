"""Second token matcher over the same reconstructed declarations (Python 3.12).
No argparse parsing is used here. Unsupported token patterns abstain."""
import argparse as ap
from cli_contract import need

class Conflict(Exception): pass

def test(p,argv):
    def enforce(ok):
        if not ok: raise Conflict
    def value(a,s):
        try: v=a.type(s) if a.type else s
        except (ValueError,TypeError,OverflowError):raise Conflict
        enforce(a.choices is None or v in a.choices)
    def limits(a):
        n=a.nargs
        if n is None:return 1,1
        if type(n)==int:return n,n
        need(n in ('+','*','?'),'variable_arity')
        return (1 if n=='+' else 0),(1 if n=='?' else len(argv))
    def layer(p,items):
        actions=p._actions
        seen=set()
        pos=[a for a in actions if not a.option_strings]
        options={k:a for a in actions for k in a.option_strings}
        free=[];i=0
        sub=next((a for a in pos if isinstance(a,ap._SubParsersAction)),None)
        need(sub is None or len(pos)==1,'positional_subparser')
        while i<len(items):
            s=items[i];i+=1
            if s.startswith('-'):
                need(s not in ('--','-'),'dash')
                opt,eq,val=s.partition('=')
                if opt not in options:
                    need(opt.startswith('--') and not any(k.startswith(opt) for k in options),'abbreviation')
                    raise Conflict
                a=options[opt];seen.add(a)
                lo,hi=limits(a)
                vs=[]
                if eq:
                    enforce(lo<=1<=hi)
                    vs=[val]
                else:
                    while i<len(items) and len(vs)<hi and not items[i].startswith('-'):
                        vs.append(items[i]);i+=1
                    enforce(len(vs)>=lo)
                for v in vs:value(a,v)
            elif sub:
                enforce(s in sub.choices);seen.add(sub)
                layer(sub.choices[s],items[i:])
                break
            else:free.append(s)
        if sub is None:
            for j,a in enumerate(pos):
                lo,hi=limits(a)
                need(lo==hi or j==len(pos)-1 or all(x.nargs=='?' for x in pos[j:]),'mixed_arity')
                enforce(len(free)>=lo)
                for s in free[:hi]:value(a,s)
                free=free[hi:]
            enforce(not free)
        for a in actions:
            if a.required and (a.option_strings or a is sub):enforce(a in seen)
        for g in p._mutually_exclusive_groups:
            n=sum(a in seen for a in g._group_actions)
            enforce(n<=1 and (n or not g.required))
    try:layer(p,argv);return 'V'
    except Conflict:return 'I'
