"""Offline replication. Run from any directory after extracting the three archives."""
import argparse
import csv
import hashlib
import shutil
import subprocess
import sys
from pathlib import Path
sys.dont_write_bytecode = True
import analysis

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
OUT = ROOT / 'reproduced'
RESULTS = ROOT / 'Experimental_Results'

def check_manifests():
    for folder in [HERE, ROOT / 'Research_Data', RESULTS]:
        listing = folder / 'SHA256SUMS'
        if not listing.exists():
            raise SystemExit(f'Missing {listing}. Extract all three archives into the same directory.')
        entries = listing.read_text(encoding='utf-8').splitlines()
        for entry in entries:
            expected, name = entry.split('  ', 1)
            path = folder / name
            if not path.is_file() or hashlib.sha256(path.read_bytes()).hexdigest() != expected:
                raise SystemExit(f'Missing or altered file: {folder.name}/{name}')
        print(f'PASS integrity {folder.name} ({len(entries)} files)',flush=True)

def run(*argv, cwd=ROOT):
    subprocess.run([sys.executable,'-B',*map(str,argv)],cwd=cwd,check=True)

def bootstrap():
    target = OUT / 'bootstrap'
    target.mkdir(exist_ok=True,parents=True)
    shutil.copyfile(RESULTS/'calls/calls.csv',target/'calls.csv')
    run(HERE/'bootstrap.py',cwd=target)
    assert analysis.read(target/'effects.csv')==analysis.read(RESULTS/'calls/effects.csv')
    print('PASS 10000 repository bootstrap draws and leave-one-repository-out estimates')

def main():
    if not __debug__:
        raise SystemExit('Python assertions must be enabled. Run without -O and unset PYTHONOPTIMIZE.')
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--bootstrap',action='store_true',help='also regenerate repository intervals with NumPy')
    parser.add_argument('--fixtures',action='store_true',help='also run the static analyzer tests and controlled pairs')
    args = parser.parse_args()
    check_manifests()
    target = OUT/'tables'
    analysis.generate(target)
    expected = sorted((RESULTS/'tables').glob('*.csv'))
    for saved in expected:
        actual = target / saved.name
        assert analysis.read(saved)==analysis.read(actual), f'Mismatch in {saved.name}'
    print(f'PASS {len(expected)} tables match the archived values',flush=True)
    if args.bootstrap:
        bootstrap()
    if args.fixtures:
        run('-m','unittest','discover','-s',HERE/'t3')
        run(HERE/'run_packages.py','fixtures')
    print('PASS Requested checks complete. See reproduced/ for generated files.')

if __name__=='__main__':
    main()
