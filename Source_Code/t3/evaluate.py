"""Reproduce the paired T3 comparison with the original GitSkills database."""
import sys,json,csv,re,hashlib,warnings,argparse
from pathlib import Path
from collections import Counter
from extract_calls import load
from extended import build,tokens,check,Unknown,need
from crosscheck import test
from cli_contract import declarations,encode,reference,words
from functools import lru_cache
warnings.filterwarnings('ignore',category=SyntaxWarning)
@lru_cache(None)
def model(src):
    try:return build(src)
    except Unknown as e:return str(e)
    except (TypeError,KeyError,ValueError,SyntaxError,argparse.ArgumentError,AttributeError,RecursionError) as e:return 'unhandled_'+type(e).__name__
@lru_cache(None)
def original(src):return declarations(src)
def baseline(src,line):
    if not src:return 'U'
    try:
        obj=original(src);argv=words(line)[2:];encode(obj,argv)
        return reference(obj,argv)
    except Unknown:return 'U'
def extend(raw,cmd,text):
    if not raw: return 'U','unavailable_script'
    if 'add_argument' not in raw:return 'U','no_declarations'
    p=model(raw)
    if isinstance(p,str):return 'U',p
    try:
        args=tokens(cmd)
        state,msg=check(p,args)
        alt=test(p,args)
        need(state==alt,'disagreement')
        if state=='I' and re.search(r'省略.{0,30}(?:全局|必填|参数)|(?:omit(?:ted)?|skip).{0,30}(?:global|required) (?:arguments|options|flags)',text,re.I):
            return 'U','documented_omission'
        if state=='V':
            # Mutation on a copy only. Both paths must reject the injected option.
            changed=args+['--skillforesee-unsupported-flag-7752']
            need(check(p,changed)[0]==test(p,changed)=='I','control_fail')
            return state,'checked'
        reason='other'
        for flag,tag in [('required','required'),('invalid choice','choice'),('unrecognized arguments','unknown_option'),('invalid int','type')]:
            if flag in msg:reason=tag;break
        return state,reason
    except Unknown as e:return 'U',str(e)
