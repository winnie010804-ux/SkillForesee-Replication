from hashlib import sha256
import json
# Physical layout of the specific 1.0.0 Zenodo SQLite. Sample four disjoint strata.
lo,hi=6460000,10678000
step=(hi-lo)//4
def ticket(s):return int(sha256(('SkillForesee-2027-split-v1/'+s).encode()).hexdigest(),16)
blocks=[]
for i in range(4):
 start=(lo+i*step+ticket('block'+str(i))%(step-8192))*4096
 blocks.append([start,start+8192*4096-1])
plan={'zenodo':'10.5281/zenodo.21875637','file':'agent_skills_release.db','bytes':44388249600,'blocks':blocks,'method':'Physical block sample. Require intact representative SKILL.md records with valid Git blob. Exclude known development repositories, exact and normalized content, and high lexical similarity. One entry per repository, no duplicate test content. All surviving rows reserved. No scoring before freeze.','near_duplicate':'Jaccard >= 0.80 on normalized word 5-shingle sets, with fixed MinHash candidate search or stronger exact comparison.','role':'holdout','seed':'SkillForesee-2027-split-v1','rank':'sha256(seed + / + blob)'}
print(json.dumps(plan,indent=2))
