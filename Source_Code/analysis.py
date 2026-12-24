"""Rebuild every numerical exhibit from review records and fixed predictions."""
import csv
import hashlib
import json
import math
from collections import Counter
from itertools import combinations
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DATA = ROOT / 'Research_Data'
RESULTS = ROOT / 'Experimental_Results'
TYPES = ['T'+str(i) for i in range(1,8)]

def read(path):
    with path.open(encoding='utf-8-sig',newline='') as f:
        return list(csv.DictReader(f))

def records(path):
    with path.open(encoding='utf-8') as f:
        return list(map(json.loads,f))

def pct(x,n):
    return f'{100*x/n:.2f}'

def labels(s):
    return set(filter(None,s.split(';')))

def keyed(rows,field):
    d = {r[field]:r for r in rows}
    assert len(d)==len(rows), field
    return d

def agreement(name, pairs):
    n = len(pairs)
    a,b = (Counter(col) for col in zip(*pairs))
    agree = sum(x==y for x,y in pairs)
    expected = sum(a[k]*b[k] for k in a)/(n*n)
    kappa = (agree/n-expected)/(1-expected)
    return (name,n,agree,n-agree,pct(agree,n),f'{kappa:.6f}')

def write(directory, filename, header, rows):
    with (directory/(filename+'.csv')).open('w',encoding='utf-8',newline='') as f:
        w = csv.writer(f,lineterminator='\n')
        w.writerow(header.split())
        w.writerows(rows)

def history(out):
    d = DATA/'history'
    screen = read(d/'screening.csv')
    selected = {x['event'] for x in screen if x['status']=='confirmed'
                and x['skill_scope']=='1' and x['grade'] in ('E2','E3')}
    events = keyed(read(d/'events.csv'),'event')
    assert len(screen)==1197 and len(selected)==806
    assert set(events)==selected=={r['event'] for r in screen if r['included']=='1'}
    assert len({r['repository'] for r in events.values()})==108
    pairs = [(x['primary'],x['other']) for x in events.values() if x['other'] in TYPES]
    freq = Counter(tuple(sorted(p)) for p in pairs if p[0]!=p[1])
    assert len(pairs)==413 and sum(freq.values())==82
    write(out,'disagreements','class_a class_b events',[(a,b,freq[a,b]) for a,b in combinations(TYPES,2)])
    rows = read(d/'annotations.csv')
    assert len(rows)==1231
    statuses = Counter(x['final_status'] for x in rows)
    confirmed = {x['record']:x for x in rows if x['final_status']=='defect'}
    assert statuses==dict(defect=867,pending=273,excluded=68,out_of_scope=21,satisfied=2)
    earlier=keyed(read(d/'earlier.csv'),'record')
    assert earlier.keys()=={r['record'] for r in rows}
    previous=Counter(x['status'] for x in earlier.values())
    assert previous==dict(defect=721,pending=433,excluded=66,out_of_scope=11)
    write(out,'adjudication','status earlier final',[(k,previous[k],statuses[k]) for k in sorted(statuses)])
    paired = [(x['a_primary'],x['b_primary']) for x in rows if x['a_status']==x['b_status']=='defect']
    agree = [agreement('historical_primary',pairs),
             agreement('expanded_status',[(x['a_status'],x['b_status']) for x in rows]),
             agreement('both_defect_primary',paired)]
    assert [(r[1],r[2]) for r in agree]==[(413,331),(1231,827),(656,616)]
    write(out,'agreement','comparison n agree disagree agreement_pct cohen_kappa',agree)
    counts = []
    for t in TYPES:
        subset = [x for x in confirmed.values() if x['final_primary']==t]
        revisions = [x['full_revision'] for x in subset if x['full_revision']]
        repos = {x['repository'] for x in subset if x['repository']}
        counts.append((t,len(subset),pct(len(subset),len(confirmed)),len(repos),len(revisions),len(set(revisions))))
    assert [x[1] for x in counts]==[331,5,157,93,232,23,26]
    assert [counts[i][3::2] for i in [0,4]]==[(52,66),(52,102)]
    write(out,'taxonomy','class records record_pct repositories records_with_full_revision distinct_full_revisions',counts)
    replay = read(RESULTS/'history/replay.csv')
    assert len(replay)==8 and all(labels(x['event_ids'])<=events.keys() for x in replay)
    targets=read(d/'targets.csv')
    old=read(RESULTS/'history/target_results.csv')
    snapshots=read(d/'snapshots.csv')
    assert len(snapshots)==16 and len({r['pair'] for r in snapshots})==8
    assert len(targets)==len(old)==11
    for g in replay:
        refs={x['target']:x for x in targets if x['group']==g['group']}
        alerts={x['target']:x for x in old if x['group']==g['group']}
        assert len(refs)==int(g['targets'])
        assert (refs.keys()<=alerts.keys())==bool(int(g['located']))
        match=all(t in alerts and alerts[t]['verdict']==r['expected_type'] and
                  (not r['expected_alternative'] or r['expected_alternative']==alerts[t]['alternative'])
                  for t,r in refs.items())
        assert match==bool(int(g['matched']))
    summary=[]
    for t in ['T2','T5','all']:
        group=[x for x in replay if t in ('all',x['reference'])]
        summary.append((t,len(group),*[sum(int(x[k]) for x in group) for k in
                                     ['targets','located','matched','post_repair_targets']]))
    assert summary[-1][1:]==(8,11,8,3,0)
    write(out,'replay','class groups targets located_groups type_matches post_repair_targets',summary)
    bindings=keyed(read(d/'bindings.csv'),'record')
    assert bindings.keys()==confirmed.keys()
    for k,x in bindings.items():
        r=confirmed[k]
        assert (x['primary'],x['secondary'])==(r['final_primary'],r['final_secondary'])
        agreed=all(r['a_'+col]==r['b_'+col]==r['final_'+col] for col in ['status','primary','secondary'])
        assert int(x['agreement_flag'])==agreed
    prediction=keyed(read(RESULTS/'history/paired.csv'),'sample_id')
    manifest=keyed(read(DATA/'packages/manifest.csv'),'id')
    assert prediction.keys()==manifest.keys()
    assert all(prediction[k]['tree_sha256']==manifest[k]['tree'] for k in prediction)
    analysis=[]
    for scope in ('merged','agreement_subset'):
        linked=[r for r in bindings.values() if r['binding']=='unique'
                and (scope=='merged' or r['agreement_flag']=='1')]
        targets={(r['package'],t) for r in linked for t in [r['primary'],r['secondary']] if t}
        base,ext=({(i,t) for i,t in targets if t in labels(prediction[i][k])}
                  for k in ['baseline','extended'])
        gains=ext-base
        non={(i,t) for i,t in targets if t!='T1'}
        cluster=Counter(manifest[i]['repository'] for i,t in gains)
        analysis.append((scope,len(linked),len({i for i,t in targets}),len(targets),len(base),len(ext),
                         len(gains),len(base-ext),len(gains&non),len(non),len(non&base),len(non&ext),
                         len(cluster),max(cluster.values())))
    assert analysis[0][1:]==(320,273,275,154,199,45,0,0,68,1,1,5,30)
    write(out,'historical_pairs','scope records packages pairs baseline extended gained lost non_T1_gained non_T1_pairs non_T1_base non_T1_extended gain_repos largest_repo_gain',analysis)
    print('PASS history   1197 candidates, 806 in scope, 1231 expanded records, 867 confirmed')

def packages(out):
    p = RESULTS/'packages'
    meta = keyed(read(DATA/'packages/manifest.csv'),'id')
    reference = {(r['id'],r['label']) for r in read(DATA/'packages/reference.csv')}
    assert len(meta)==527 and len(reference)==250 and sum(t=='T1' for _,t in reference)==240
    early,updated = read(p/'early.csv'),read(p/'updated.csv')
    assert len(early)==len(updated)==2108
    trees={(x['sample_id'],x['arm']):x['tree'] for x in early}
    assert all(trees[x['id'],x['arm']]==x['tree'] for x in updated)
    subset={x['sample_id'] for x in early if x['multi']==x['known']=='1'}
    assert len(subset)==300 and subset=={x['id'] for x in updated if x['primary']=='1'}
    support={(i,t) for i,t in reference if i in subset}
    assert len(support)==119
    view=[]
    for version,rows,key in [('early',early,'sample_id'),('updated',updated,'id')]:
        sets={}
        for arm in 'ABCD':
            alarms={(x[key],t) for x in rows if x['arm']==arm and x[key] in subset for t in labels(x['labels'])}
            sets[arm]=alarms&support
            view.append((version,arm,int(arm in 'BD'),int(arm in 'CD'),len(subset),len(support),len(sets[arm])))
        if version=='early':
            assert len({meta[i]['repository'] for i,t in sets['B']-sets['A']})==3
    assert [x[-1] for x in view]==[76,110,78,112,76,110,79,113]
    write(out,'package_evidence','version arm directory_visible complete_package packages known_pairs hits',view)
    real=keyed(read(p/'real.csv'),'id')
    cons=keyed(read(p/'conservative.csv'),'id')
    assert real.keys()==cons.keys()==meta.keys()
    assert all(r['tree']==meta[i]['tree'] for i,r in real.items())
    tables=[];hits={}
    for m in ['B0','B1','B2','conservative_B2','Ours']:
        alarms={(i,t) for i,r in real.items() for t in labels(cons[i]['labels'] if m=='conservative_B2' else r[m])}
        hits[m]=alarms&reference
        n1=sum(t=='T1' for _,t in hits[m])
        tables.append((m,n1,len(hits[m])-n1,len(hits[m]),len(alarms),len({i for i,t in alarms})))
    assert [x[3:] for x in tables]==[(179,184,184),(241,396,336),(241,401,338),(240,266,266),(244,261,261)]
    write(out,'baselines','method T1_hits non_T1_hits hits alert_pairs alert_packages',tables)
    gain=hits['Ours']-hits['B2'];loss=hits['B2']-hits['Ours']
    n=len(gain)+len(loss)
    exact=min(1,2*sum(math.comb(n,k) for k in range(min(len(gain),len(loss))+1))/2**n)
    assert exact==0.25 and {t for i,t in gain}=={'T5'} and not loss
    write(out,'paired_test','new_hits lost_hits two_sided_exact_p',[(len(gain),len(loss),exact)])
    pairs=read(p/'pairs.csv')
    assert len(pairs)==66 and len({(x['target'],x['case']) for x in pairs})==33
    control=[]
    for m in ['B0','B1','B2','Ours']:
        control.append((m,*[sum(x['target'] in labels(x[m]) for x in pairs if x['role']==role)
                             for role in ('mutant','normal')]))
    assert [x[1:] for x in control]==[(2,0),(4,0),(6,0),(31,0)]
    write(out,'controlled_pairs','method target_mutants target_controls',control)
    print('PASS packages  527 packages, 250 positives, 300-package subset, 33 controlled pairs')

def calls(out):
    base=RESULTS/'calls'
    rows=read(base/'calls.csv')
    locations=records(DATA/'calls/locations.jsonl')
    keys={(r['doc'],int(r['line'])) for r in rows}
    assert len(rows)==len(keys)==len(locations)==1583
    for r,l in zip(rows,locations):
        assert (r['doc'],int(r['line']),r['repo'])==(l['blob'],l['line'],l['repo'])
        assert r['prior']==r['full']
    docs={r['doc'] for r in rows}
    repos=Counter(r['repo'] for r in rows)
    assert (len(docs),len(repos))==(284,215)
    assert [sum(int(r[k]) for r in rows) for k in ('bound','restored')]==[839,927]
    arms=['original','original_plus','new_raw','full','no_ast_ext','no_constraints','no_cross','no_template','no_context','no_crosscheck']
    totals=[];saved=keyed(read(base/'cli_summary.csv'),'arm')
    for arm in arms:
        freq=Counter(x[arm] for x in rows)
        assert set(freq)<=set('VIU')
        decided=freq['V']+freq['I']
        assert all(int(saved[arm][s])==freq[s] for s in 'VIU')
        totals.append((arm,freq['V'],freq['I'],freq['U'],decided,pct(decided,len(rows)),decided-int(saved['full']['decided'])))
    assert [r[4] for r in totals]==[241,298,567,645,319,565,612,627,680,647]
    write(out,'call_arms','arm V I U decided decided_pct delta_vs_full',totals)
    gains=Counter()
    interaction=set()
    for x in rows:
        if x['original']!='U':
            assert x['original']==x['full']==x['original_plus']==x['new_raw']
        elif x['full']!='U':
            a,b=x['new_raw']!='U',x['original_plus']!='U'
            assert not(a and b)
            source='analysis' if a else 'restoration' if b else 'both_required'
            if source=='both_required':
                interaction.add(x['repo'])
            gains[source,x['full']]+=1
    added=[(k,gains[k,'V'],gains[k,'I'],gains[k,'V']+gains[k,'I']) for k in ['analysis','restoration','both_required']]
    assert [t[1:] for t in added]==[(310,16,326),(56,1,57),(21,0,21)] and len(interaction)==3
    write(out,'new_decisions','source V I total',added)
    counts=Counter(x['full_reason'] for x in rows if x['full']=='U')
    primary=['missing','no_declarations','symbolic','documented_omission']
    reasons=[(k,counts[k]) for k in primary]+[('other',sum(v for k,v in counts.items() if k not in primary))]
    assert [n for _,n in reasons]==[656,112,69,35,66]
    write(out,'unresolved','reason calls share_pct',[(k,v,pct(v,sum(counts.values()))) for k,v in reasons])
    context=[r for r in rows if r['no_context']!=r['full']]
    assert len(context)==35 and len({r['doc'] for r in context})==1
    assert all(r['no_context']=='I' and r['full']=='U' for r in context)
    checks=read(base/'parser_checks.csv')
    assert len(checks)==21
    assert {(x['doc'],x['line']) for x in checks}=={(r['doc'],r['line']) for r in rows if r['original']=='I'}
    assert all(x['trial']==x['native']==x['second_read']=='IVI' for x in checks)
    entry=read(base/'entry_checks.csv')
    assert {r['blob'] for r in entry}=={r['doc'] for r in rows if r['original']!='U'}
    clean=[x for x in entry if x['t1']=='VVV']
    conflicts=[x for x in clean if int(x['incompatible'])>0]
    full=[r for r in rows if r['full']=='I']
    freq=Counter(r['repo'] for r in full)
    results=[('original_parser_checks',len(checks)),('original_decided_docs',len(entry)),
             ('passed_three_entry_checks',len(clean)),('passing_docs_with_conflicts',len(conflicts)),
             ('passing_repos_with_conflicts',len({x['repo'] for x in conflicts})),
             ('passing_conflict_calls',sum(int(x['incompatible']) for x in conflicts)),
             ('extended_conflicts',len(full)),('extended_conflict_docs',len({r['doc'] for r in full})),
             ('extended_conflict_repos',len(freq)),('top_three_repos_conflicts',sum(v for _,v in freq.most_common(3)))]
    assert [n for _,n in results]==[21,50,39,3,3,4,38,10,9,26]
    write(out,'conflict_checks','measure count',results)
    print('PASS calls     1583 calls, 241 to 645 decisions, 21 parser checks, 938 unresolved')

def holdout(out):
    docs=read(DATA/'split/holdout.csv')
    assert len(docs)==6322
    for col,file in [('git_blob','blobs'),('repository_sha256','repositories'),('normalized_sha256','normalized')]:
        ids={d[col] for d in docs}
        assert len(ids)==6322 and ids.isdisjoint((DATA/'split'/('dev_'+file+'.txt')).read_text().split())
    versions=[keyed(records(RESULTS/'holdout'/(v+'.jsonl')),'id') for v in ('base','current')]
    before,after=versions
    assert before==after and set(after)==set(range(6322)) and not any('error' in x for x in after.values())
    flags={i:{v for c,v,rule,line in row['events'] if v in TYPES} for i,row in after.items()}
    any_alert=sum(bool(s) for s in flags.values())
    t1=sum('T1' in s for s in flags.values())
    calls={(i,line,end,h) for i,row in after.items() for line,end,h in row['calls']}
    external=read(RESULTS/'holdout/calls.csv')
    assert all(x['state']=='U' for x in external)
    assert calls=={(int(x['id']),int(x['line']),int(x['end']),x['command_sha256']) for x in external}
    calling=len({r[0] for r in calls})
    assert (any_alert,t1,calling,len(calls))==(514,511,127,551)
    write(out,'holdout','documents alerts alert_pct T1_docs T1_share_of_alerts_pct call_docs unresolved_calls',
          [(len(docs),any_alert,pct(any_alert,len(docs)),t1,pct(t1,any_alert),calling,len(calls))])
    d=DATA/'review50'
    sample=read(d/'sample.csv')
    seed=(d/'seed.txt').read_text().strip()
    order=sorted(docs,key=lambda r:hashlib.sha256((seed+'/'+r['git_blob']).encode()).digest())
    assert len(sample)==50 and len({x['repository_sha256'] for x in sample})==50
    index=[]
    for i,(s,r) in enumerate(zip(sample,order[:50]),1):
        assert s['ID']==f'S{i:02}' and all(s[k]==v for k,v in r.items())
        index.append((s['ID'],s['git_blob']))
    write(out,'review_draw','ID git_blob',index)
    stats=[];composition=[]
    for key in ['a','b','merged']:
        r=read(d/(key+'.csv'))
        assert [x['ID'] for x in r]==[x['ID'] for x in sample]
        f=Counter(x[t] for x in r for t in TYPES)
        assert sum(f.values())==350 and set(f)<={'1','0','U','NA'}
        n=sum(any(x[t]=='1' for t in TYPES) for x in r)
        stats.append((key,n,f['1'],f['0'],f['U'],f['NA']))
        for t in TYPES:
            pos=sum(x[t]=='1' for x in r)
            composition.append((key,t,pos,pct(pos,len(r)),pct(pos,f['1'])))
    assert [r[2] for r in composition if r[1]=='T1']==[11,10,13]
    assert stats[-1][1:]==(29,52,217,10,71)
    assert [r[2] for r in composition if r[0]=='merged']==[13,0,7,12,11,7,2]
    write(out,'review_counts','sheet positive_documents positives zeros unresolved not_applicable',stats)
    write(out,'review_labels','sheet class positives pct_of_50_docs pct_of_positive_labels',composition)
    objects=read(d/'objects.csv')
    per_doc=Counter(x['ID'] for x in objects)
    assert all(int(x['verified_files'])==per_doc[x['ID']] for x in read(d/'coverage.csv'))
    assert len(objects)==105 and sum(int(x['python']) for x in objects)==28
    print('PASS holdout   6322 documents, 514 alerts, 511 T1, 50 drawn, 29 positive, 52 labels')

def generate(out):
    out.mkdir(exist_ok=True,parents=True)
    for fn in [history,packages,calls,holdout]:
        fn(out)
