"""Match the sixteen historical trees and the eleven referenced paths by digest."""
import csv
import hashlib
import sys
from pathlib import Path
from replay import batch

root=Path(__file__).resolve().parents[2]
data=root/'Research_Data/history'
results=root/'Experimental_Results/history'

def read(path):
    with path.open() as f:return list(csv.DictReader(f))

def digest(s):
    return hashlib.sha256(s.encode()).hexdigest() if s else ''

def main(archives):
    assert __debug__
    trees=batch(archives)['trees']
    meta={(x['pair'],x['stage']):x['tree'] for x in read(data/'snapshots.csv')}
    assert set(trees)==set(meta.values()) and len(trees)==16
    actual=[]
    for row in read(data/'targets.csv'):
        for stage in ['parent','fix']:
            events=trees[meta[row['pair'],stage]]['events']
            found=[e for e in events if digest(e['target'])==row['target']]
            if stage=='fix':
                assert not found
                continue
            assert len(found)==1
            e=found[0]
            actual.append(dict(group=row['group'],target=row['target'],verdict=e['verdict'],
                               alternative=digest(e.get('alternative'))))
    assert actual==read(results/'target_results.csv')
    print('PASS history   16 snapshots, 11 targets and post-repair checks')

if __name__=='__main__':main(sys.argv[1])
