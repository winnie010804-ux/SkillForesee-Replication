"""Narrow, fail-closed extractor for single numbered plans and linear pathlib scripts."""
import ast
import posixpath as pp
import re
from collections import defaultdict

def inside(root,p):
    return not (p.startswith(('/', '../')) or p=='..') and (not root or p.startswith(root+'/'))

TICK=chr(96)
RESOURCE=re.compile(r'\x60((?:\./)?[\w.-]+(?:/[\w.-]+)*\.[\w]{1,12})\x60|\[[^\]]*\]\(([\w./-]+\.\w+)\)')
def names(text):
    return list(dict.fromkeys(a or b for a,b in RESOURCE.findall(text)))

def section(text):
    heading='';fence='';num=0;out={}
    for i,l in enumerate(text.splitlines(),1):
        fence_start=re.match(r'^\s*(~{3,}|\x60{3,})',l)
        if fence_start:
            token=fence_start[1]
            if not fence:fence=token
            elif token[0]==fence[0] and len(token)>=len(fence):fence=''
            continue
        if fence:continue
        h=re.match(r'^#{1,6}\s+(.+?)\s*$',l)
        if h:
            heading=h[1].casefold().strip();num=i
        out[i]=(num,heading,l)
    return out

DEMO=re.compile(r'\b(?:examples?|optional|alternative|sample|demo|troubleshooting|appendix|fallback|illustration)\b|示例|可选|例如|备选|排错|演示',re.I)
CONTROL=re.compile(r'\b(?:unless|otherwise|maybe|might|may|optional|optionally|sometimes|instead|already|never|skip|fallback|not required|do not|don.t|avoid|either|or)\b|如有|若有|可选|不要|无需|跳过|避免|或者|亦可',re.I)
ORDER=re.compile(r'^\s*(\d{1,3})[.)、]\s*(.*)$')
READ=re.compile(r'^(?:(?:then|must|always)\s+)?(?:read\b|load\b|open\b|consume\b|parse\b|读取|打开|载入|加载)',re.I)
WRITE=re.compile(r'^(?:(?:then|must|always)\s+)?(?:generate\b|create\b|write\b|produce\b|save\b|生成|创建|写入|保存)',re.I)
INPUT=re.compile(r'(?:\buser\b.{0,35}\b(?:uploads?|supplies|provides?|must supply|must upload)\b|\buser[- ](?:provided|uploaded)\b|由用户(?:负责)?(?:上传|提供)|用户(?:应|必须|需|需要|负责)?(?:上传|提供))',re.I)
PRODUCED=re.compile(r'(?:\b(?:skill|workflow|script)\s+(?:must\s+|will\s+)?(?:creates?|generates?|produces?)\b|由(?:本\s*)?(?:skill|技能|流程)(?:负责)?(?:生成|创建)|(?:本\s*)?(?:skill|技能|流程)(?:必须|负责)(?:生成|创建))',re.I)
CHECK=re.compile(r'^(?:check\b|verify\b|ensure\b|if\b|检查|确认|若|如果)',re.I)
PAUSE=re.compile(r'\b(?:pause|stop|wait|halt)\b|暂停|停止|等待',re.I)
ASK=re.compile(r'\b(?:ask|request|prompt|notify|remind)\b|提示|请求|提醒|通知',re.I)
MISSING=re.compile(r'\b(?:missing|absent|unavailable|not uploaded|not found)\b|缺失|没有上传|未上传|不存在|未提供|缺少|找不到',re.I)
FORBID=re.compile(r'\b(?:ignore|without|continue anyway)\b|忽略|继续执行|不停止',re.I)
def clean(l):return re.sub(r'[*_]{2}|\x60','',l.strip()).strip(' -•')
def ordered(text):
    """Use only one explicit plan per document, one resource per operation."""
    lines=section(text)
    decl=defaultdict(list);plans=defaultdict(list)
    for i,(h,title,l) in lines.items():
        if DEMO.search(title):continue
        p=names(l)
        if len(p)==1 and not CONTROL.search(l):
            if INPUT.search(l):decl[p[0]].append((i,'user'))
            if PRODUCED.search(l):decl[p[0]].append((i,'generated'))
        m=ORDER.match(l)
        if m:plans[h].append((i,int(m[1]),m[2],title))
    if not plans:return [],None
    if len(plans)>1:return [],'multiple_numbered_sections'
    group=next(iter(plans.values()))
    if not re.fullmatch(r'(?:steps?|instructions?|workflow|procedure|process|操作步骤|步骤|工作流程|执行流程|流程|操作流程)',group[0][3],re.I):
        return [],'unbound_ordered_list'
    if [v for _,v,_,_ in group]!=list(range(1,len(group)+1)):
        return [],'nonsequential_numbering'
    ops=defaultdict(list)
    for i,n,body,title in group:
        p=names(body)
        line=clean(body)
        if len(p)!=1 or DEMO.search(body) or CONTROL.search(body) or FORBID.search(body):
            return [],'ambiguous_step'
        if re.search(r'(?:\band\s+(?:read|load|generate|write|create)|再(?:读取|加载|生成|写入)|(?<!\w)then\s+(?:read|load|generate|write|create))',line,re.I):return [],'multiple_actions'
        if CHECK.search(line):
            if not (MISSING.search(line) and PAUSE.search(line) and ASK.search(line)):
                return [],'guard_incomplete'
            op='guard'
        elif re.search(r'\b(?:if|unless|when|before|after)\b|如果|此前|之前|之后|完成后',line,re.I):
            return [],'conditional_step'
        elif READ.search(line):op='read'
        elif WRITE.search(line):op='write'
        else:return [],'unsupported_step'
        ops[p[0]].append((i,op))
    # Do not infer the absence of a guard when it may appear in unparsed prose.
    numbered={i for i,_,_,_ in group}
    for j,(_,heading,l) in lines.items():
        if j in numbered or DEMO.search(heading) or l.startswith('#'):continue
        if CHECK.search(clean(l)) or PAUSE.search(l) or ASK.search(l) or WRITE.search(clean(l)) or READ.search(clean(l)):
            return [],'other_preconditions_or_steps'
    out=[]
    for p,seq in ops.items():
        events=sorted(decl[p]+seq)
        if not any(a=='read' for _,a in seq):continue
        out.append((p,events))
    return out,None

class Unsupported(Exception):pass

def script_ops(code,filename):
    """Only imported pathlib.Path, literal components, unconditional calls and a main guard.
    Parse AST as data. No imports, evaluation, subprocess or execution of package code.
    """
    tree=ast.parse(code)
    paths={};imported=False;ops=defaultdict(list)
    def path_expr(e):
        if isinstance(e,ast.Name) and e.id in paths:return paths[e.id]
        if isinstance(e,ast.Call) and not e.keywords:
            fn=e.func
            if isinstance(fn,ast.Name) and fn.id=='Path' and imported and len(e.args)==1 and isinstance(e.args[0],ast.Name) and e.args[0].id=='__file__':
                return filename
            if isinstance(fn,ast.Attribute) and fn.attr=='resolve' and not e.args:
                return path_expr(fn.value)
        if isinstance(e,ast.Attribute) and e.attr=='parent':
            base=path_expr(e.value)
            if not base:raise Unsupported()
            return pp.dirname(base)
        if isinstance(e,ast.BinOp) and isinstance(e.op,ast.Div):
            a=path_expr(e.left);b=e.right
            if isinstance(b,ast.Constant) and isinstance(b.value,str) and re.fullmatch(r'[\w./-]+',b.value) and not b.value.startswith('/') and '..' not in b.value.split('/'):
                return pp.normpath(pp.join(a,b.value))
        raise Unsupported()
    def expr(e,i,name=None):
        if isinstance(e,ast.Call) and isinstance(e.func,ast.Attribute):
            fn=e.func.attr
            if fn in ('write_text','read_text','write_bytes','read_bytes'):
                if any(k.arg!='encoding' or not isinstance(k.value,ast.Constant) for k in e.keywords):raise Unsupported()
                if fn.startswith('write'):
                    if len(e.args)!=1 or not isinstance(e.args[0],ast.Constant) or name is not None:raise Unsupported()
                    if not isinstance(e.args[0].value,str if fn=='write_text' else bytes):raise Unsupported()
                    action='write'
                else:
                    if e.args:raise Unsupported()
                    action='read'
                ops[path_expr(e.func.value)].append((i,action))
                return
        if name is not None:paths[name]=path_expr(e)
        elif not isinstance(e,ast.Constant):raise Unsupported()
    def walk(stmts,depth=0):
        nonlocal imported
        for s in stmts:
            if isinstance(s,ast.ImportFrom) and not s.level and s.module=='pathlib' and len(s.names)==1 and s.names[0].name=='Path' and s.names[0].asname is None:
                imported=True
            elif isinstance(s,ast.Expr):expr(s.value,s.lineno)
            elif isinstance(s,ast.Assign) and len(s.targets)==1 and isinstance(s.targets[0],ast.Name):
                n=s.targets[0].id
                if n in ('Path','__file__','__name__'):raise Unsupported()
                paths.pop(n,None)
                expr(s.value,s.lineno,n)
            elif not depth and isinstance(s,ast.If) and not s.orelse and ast.unparse(s.test)=="__name__ == '__main__'":walk(s.body,1)
            else:raise Unsupported()
    walk(tree.body)
    if not imported:raise Unsupported()
    return dict(ops)
