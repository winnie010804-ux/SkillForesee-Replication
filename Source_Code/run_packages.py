"""Replay the included synthetic pairs or a separately held frozen package packet."""
import argparse
import csv
import json
import sys
from pathlib import Path

here = Path(__file__).resolve().parent
root = here.parent
data = root / 'Research_Data/packages'
reference = root / 'Experimental_Results/packages'
out = root / 'reproduced/packages'
parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument('mode', choices=['fixtures', 'early', 'current'])
parser.add_argument('packet', type=Path, nargs='?', help='sealed directory with 527 ZIP archives')
args = parser.parse_args()
if args.mode != 'fixtures' and args.packet is None:
    parser.error('the early and current modes require a sealed packet directory')
assert __debug__, 'Run without -O'
sys.path.insert(0, str(here / 'engines' / ('early' if args.mode == 'early' else 'current')))
import skilllens
from auditor import scan
from scripts.run_e2a import packets, predict, ARMS, view
from src.evaluation.normalize import normalize
from src.pilot.rules import companions
from baselines import baselines

def labels(values):
    return ';'.join(sorted(values))

def values(cell):
    return set(filter(None, cell.split(';')))

def check(name, items, keys, source=None):
    out.mkdir(exist_ok=True, parents=True)
    with (out / name).open('w', newline='') as f:
        w = csv.DictWriter(f, list(items[0]))
        w.writeheader()
        w.writerows(items)
    def index(rows):
        result = {tuple(str(x[key]) for key in keys): x for x in rows}
        assert len(result) == len(rows)
        return result
    with (source or reference / name).open() as f:
        expected = index(list(csv.DictReader(f)))
    current = index(items)
    assert current.keys() == expected.keys(), name
    for key, row in current.items():
        for field in row:
            assert str(row[field]) == expected[key][field], (name, key, field)
    print('PASS', name, len(items))

def fixtures():
    import paired
    from module_arms import configure, arms
    cases = list(map(json.loads, (data/'cases.jsonl').open()))
    assert len(cases) == 33 and cases == json.loads(json.dumps(list(paired.cases())))
    pairs = []
    for target, name, normal, mutant, options in cases:
        for role, pkg in [('normal', normal), ('mutant', mutant)]:
            files = {p: text.encode() for p, text in pkg.items()}
            pred = baselines(files, '')
            result = skilllens.analyze(files, **options)
            pred['Ours'] = {x['verdict'] for x in result['events'] + result['omitted']
                            if x['verdict'] in {'T'+str(i) for i in range(1, 8)}}
            pairs.append(dict(target=target, case=name, role=role, tree=scan.tree_hash(files),
                              **{k: labels(v) for k,v in pred.items()}))
    check('pairs.csv', pairs, ['target','case','role'])
    results = []
    for arm in [*arms, 'no_context']:
        with configure(arm):
            for target, name, normal, mutant, opts in cases:
                bad, rules = paired.score(mutant, opts, target)
                results.append(dict(arm=arm, category=target, mutation=name,
                                    normal=paired.score(normal, opts, target)[0],
                                    mutant=bad, rules=';'.join(rules)))
    check('mutations.csv', results, ['arm','category','mutation'])

def physical():
    early = args.mode == 'early'
    results, real, conservative, paired, modules = [], [], [], [], []
    if not early:
        from module_arms import configure
    for row, files in packets(args.packet):
        sid = row['sample_id']
        folder = row['directory']
        for arm in ARMS:
            pred, detail = predict(*view(files, folder, arm))
            if early:
                results.append(dict(sample_id=sid, arm=arm, **pred))
            else:
                results.append(dict(id=sid, arm=arm, primary=int(bool(folder) and len(files)>1), **pred))
            if arm == 'D':
                if early:
                    old = values(normalize(detail['baseline'], pred['tree'], files)['predicted_labels'])
                    profile = old | {h['category'] for h in detail['profile']}
                    paired.append(dict(sample_id=sid,tree_sha256=pred['tree'],baseline=labels(old),
                                       profile=labels(profile),extended=pred['labels']))
                else:
                    base = baselines(files, folder)
                    real.append(dict(id=sid,tree=pred['tree'],Ours=pred['labels'],
                                     **{k:labels(v) for k,v in base.items()}))
                    cons = base['B2'] - {'T2'}
                    if list(companions(files, 'SKILL.md')):
                        cons.add('T2')
                    conservative.append(dict(id=sid,labels=labels(cons)))
        if not early:
            for arm in ['full','no_cross','no_flow','no_authorization','no_context']:
                with configure(arm):
                    p,_ = predict(files,folder,True)
                modules.append(dict(id=sid,arm=arm,**p))
    if early:
        check('early.csv',results,['sample_id','arm'])
        check('paired.csv',paired,['sample_id'],reference.parent/'history/paired.csv')
    else:
        check('updated.csv',results,['id','arm'])
        check('real.csv',real,['id'])
        check('conservative.csv',conservative,['id'])
        check('package_modules.csv',modules,['id','arm'])

if __name__ == '__main__':
    fixtures() if args.mode == 'fixtures' else physical()
