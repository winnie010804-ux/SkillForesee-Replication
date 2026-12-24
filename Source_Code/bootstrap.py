import csv,numpy as np
from collections import Counter
data=list(csv.DictReader(open('calls.csv')))
a=['original','original_plus','new_raw','full','no_ast_ext','no_cross','no_template','no_constraints','no_context','no_crosscheck']
M=np.array([[int(row[k]!='U') for k in a] for row in data])
assert M.shape==(1583,10)
repos,group=np.unique([r['repo'] for r in data],return_inverse=True)
Z=np.column_stack([M[:,2]-M[:,0],M[:,3]-M[:,1],M[:,1]-M[:,0],M[:,3]-M[:,2],M[:,3]-M[:,2]-M[:,1]+M[:,0],M[:,3,None]-M[:,4:]])
S=np.zeros((len(repos),Z.shape[1]+1),dtype=int)
np.add.at(S,group,np.column_stack([np.ones(len(data),int),Z]))
res=np.random.default_rng(20261222).multinomial(len(repos),np.full(len(repos),1/len(repos)),10000)@S
lower,upper=np.percentile(res[:,1:]/res[:,:1]*100,[2.5,97.5],axis=0)
with open('effects.csv','w') as fp:
    w=csv.writer(fp);w.writerow(['contrast','net','pp','repo_bootstrap_low','high','repositories_changed','min_leave_one_out_pp','max_leave_one_out_pp'])
    for j,name in enumerate(['algorithm_raw','algorithm_plus','recovery_original','recovery_extended','interaction']+['full_minus_'+k for k in a[4:]]):
        v=Z[:,j].sum()
        loo=100*(v-S[:,j+1])/(len(data)-S[:,0])
        w.writerow([name,v,round(100*v/len(data),3),round(lower[j],3),round(upper[j],3),np.count_nonzero(S[:,j+1]),round(loo.min(),3),round(loo.max(),3)])
print(len(repos),Counter((x['full_reason'],x['no_crosscheck_reason']) for x in data if x['full']!=x['no_crosscheck']))
print('context docs',len({x['doc'] for x in data if x['full']!=x['no_context']}))
print(Counter((r['bound'],r['restored']) for r in data))
