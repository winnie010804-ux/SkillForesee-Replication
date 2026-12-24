"""Independent per-package scan, without access to the score table or case descriptions."""
from pathlib import Path
import sys,json,zipfile
import joint,scan

def batch(src):
    trees={}
    for p in sorted(Path(src).glob('*.zip')):
        with zipfile.ZipFile(p) as z:
            if z.testzip() is not None:raise ValueError('broken zip')
        r=joint.run(p,True,True)
        if not r['complete'] or r['tree_digest'] in trees:raise ValueError('unknown collection or duplicate tree')
        trees[r['tree_digest']]=r
    return dict(implementation={file:scan.sha(Path(__file__).with_name(file).read_bytes()) for file in
        ['path_review.py','scan.py','audit_core.py','joint.py','flow.py','replay.py']},trees=trees)
if __name__=='__main__':
    print(json.dumps(batch(sys.argv[1]),ensure_ascii=False,sort_keys=True,indent=1))
