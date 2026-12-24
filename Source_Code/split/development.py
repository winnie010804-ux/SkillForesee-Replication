"""Collect only development inputs. Do not run the detector on candidate test rows."""
import csv,sys,sqlite3,zipfile,json,re,unicodedata,hashlib
from pathlib import Path
from blocks import sha,git
from collections import Counter
def canon(s):
    return re.sub(r'^(?:https?://)?(?:www\.)?github.com/','',s.strip().lower()).rstrip('/').removesuffix('.git')
def repo(s):return sha(canon(s).encode())
def tokens(s):return ' '.join(re.findall(r'\w+',unicodedata.normalize('NFKC',s).casefold()))
def outputset(name,items):
    Path(name).write_text(''.join(x+'\n' for x in sorted(items)))
