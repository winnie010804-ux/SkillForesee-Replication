"""List public Git blob API locations from the pinned sample. No network requests."""
import csv
import hashlib
import sqlite3
import sys
from pathlib import Path
from urllib.parse import quote

def main(db):
    with db.open('rb') as f:
        if hashlib.file_digest(f,'sha256').hexdigest()!='683888c923a51952fb66f83f21351ed5bf1127ddddf380e517592ae27c367658':
            raise SystemExit('Use the pinned sample snapshot')
    database=sqlite3.connect(db.resolve().as_uri()+'?mode=ro',uri=True)
    data=Path(__file__).resolve().parents[1]/'Research_Data/calls'
    objects=(data/'cache_objects.txt').read_text().split()
    query='SELECT DISTINCT entry_sha,repo_full_name FROM artifact_siblings WHERE entry_sha IN ('+','.join('?' for _ in objects)+') ORDER BY 1,2'
    w=csv.writer(sys.stdout)
    w.writerow(['save_as','candidate_url'])
    for h,slug in database.execute(query,objects):
        w.writerow([h+'.json','https://api.github.com/repos/'+quote(slug,safe='/')+'/git/blobs/'+h])

if __name__=='__main__':main(Path(sys.argv[1]))
