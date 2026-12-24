from pathlib import Path
import csv,sys,json
from contextlib import ExitStack
from unittest.mock import patch
from collections import Counter
from auditor import plans, contracts, handoff
arms=['full','no_cross','no_flow','no_authorization','no_subflow','no_csv_join','no_shell_header']
results=[]
def empty(*a,**k):return []
def opaque(m,entry,steps):
    for s in plans.flatten(steps):
        if s.op=='workflow':s.op='unknown'
    return steps
def schema_only(m,entry):
    # Test header compatibility in isolation, without assuming any execution order.
    from auditor import flow
    import posixpath as pp
    matches=[]
    for i,(_,title,line) in m.sections[entry].items():
        step=flow.ORDER.match(line)
        if not step or not flow.PLAN_TITLE.fullmatch(title):continue
        cmd=handoff.CALL.fullmatch(step[2].strip())
        if not cmd:return
        script=m.bind(entry,cmd[1])
        spec=handoff.contract(m,entry,script) if script else None
        if not spec:return
        matches.append((*spec,m.ev(entry,i,"script")))
    if len(matches)!=2 or {x[0] for x in matches}!={'read','write'}:return
    r,w=sorted(matches,key=lambda x:x[0])
    if r[1]!=w[1]:return
    yield handoff.atom(pp.dirname(entry),r[1],"T5","T5" if set(r[2])-set(w[2]) else "V",
        "csv_schema","static_contract",[r[3],w[3],r[4],w[4]],"独立核对字段集合。")
from contextlib import contextmanager
from auditor.purpose import Context
@contextmanager
def configure(arm):
    with ExitStack() as ctx:
        def swap(mod,key,fn):ctx.enter_context(patch.object(mod,key,fn))
        if arm in ('no_cross','no_subflow'):swap(plans,'expand',opaque)
        if arm in ('no_cross','no_csv_join'):swap(handoff,'review',empty)
        if arm in ('no_cross','no_shell_header'):swap(contracts,'output_headers',empty)
        if arm=='no_flow':
            swap(plans,'verify',empty)
            swap(handoff,'review',schema_only)
        if arm=='no_authorization':swap(plans,'constraints',lambda *a:{})
        if arm=='no_context':swap(Context,'usage',lambda *args,**kw:('use',[]))
        yield

