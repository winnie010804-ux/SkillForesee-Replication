"""Replay the three entry checks on original documents with a decision."""
from pathlib import Path
import csv, json, re, sys, sqlite3, hashlib
from collections import defaultdict
import strictyaml, yaml
from jsonschema import Draft202012Validator

class Unresolved(Exception): pass

def require(condition, message):
    if not condition: raise Unresolved(message)

def schema_check(schema, value):
    require(isinstance(schema,dict) and schema.get('$schema',Draft202012Validator.META_SCHEMA['$id'])==Draft202012Validator.META_SCHEMA['$id'], 'dialect')
    require(set(schema)-{'title','description','$schema'},'empty_schema')
    def supported(node):
        if not isinstance(node,dict): return
        require(set(node)<=set('type required properties additionalProperties enum items description title $schema minimum maximum minLength maxLength const'.split()),'unsupported_schema')
        for child in node.get('properties',{}).values(): supported(child)
        for key in ('items','additionalProperties'): supported(node.get(key))
    Draft202012Validator.check_schema(schema)
    supported(schema)
    errors = list(Draft202012Validator(schema).iter_errors(value))
    return [not errors],dict(errors=[error.json_path+': '+error.validator for error in errors])

def header_check(body,schema):
    try:
        node = yaml.compose(body,Loader=yaml.SafeLoader)
        if isinstance(node,yaml.MappingNode):
            keys = [key.value for key,value in node.value]
            require(len(keys)==len(set(keys)),'duplicate_yaml_key')
        value = yaml.safe_load(body)
    except yaml.YAMLError: return [False],dict(error='YAML syntax')
    return schema_check(schema,value)

def decision(applicable, sufficient, checks):
    if applicable is False:
        return 'NA'
    if applicable is not True or sufficient is not True or not checks:
        return 'U'
    if False in checks:
        return 'I'
    return 'V' if all(value is True for value in checks) else 'U'

def fields(row):
    valid=row['frontmatter_valid']
    text=row['content']
    keys=('name','description')
    def has_fields(m):return all(isinstance(m[k],str) and m[k].strip() for k in keys)
    git='V' if valid==1 and has_fields(row) else 'I' if valid in (0,1) else 'U'
    strict='I'
    if text.startswith('---') and text.count('---')>=2:
        try:
            m=strictyaml.load(text.split('---',2)[1]).data
            if isinstance(m,dict) and set(keys)<=m.keys() and has_fields(m):strict='V'
        except strictyaml.YAMLError:pass
        except Exception:strict='U'
    pred='I'
    m=re.match(r'\A---\n(.*?)\n---(?:\n|$)',text.replace('\r\n','\n').replace('\r','\n'),re.S)
    if m:
        schema=dict(type='object',required=list(keys),properties={k:dict(type='string',minLength=1) for k in keys})
        try:pred=decision(True,True,header_check(m[1],schema)[0])
        except (Unresolved,RecursionError):pred='U'
    return pred+git+strict


def main(db):
    assert __debug__
    with db.open('rb') as f:
        assert hashlib.file_digest(f,'sha256').hexdigest()=='683888c923a51952fb66f83f21351ed5bf1127ddddf380e517592ae27c367658'
    con=sqlite3.connect(db.resolve().as_uri()+'?mode=ro',uri=True)
    con.row_factory=sqlite3.Row
    root=Path(__file__).resolve().parents[1]
    ref=root/'Experimental_Results/calls'
    docs=defaultdict(list)
    for x in csv.DictReader((ref/'calls.csv').open()):
        if x['original'] in ('I','V'):
            docs[x['doc']].append(x)
    assert len(docs)==50
    layers=list(csv.DictReader((ref/'entry_checks.csv').open()))
    for x in layers:
        rows=docs[x['blob']]
        row=con.execute('select content,frontmatter_valid,name,description from artifacts where file_sha=? and dedup_primary=1',(x['blob'],)).fetchone()
        assert fields(row)==x['t1'] and len(rows)==int(x['evaluated'])
        assert sum(i['original']=='I' for i in rows)==int(x['incompatible'])
    assert len(layers)==50
    print('PASS 50 documents, three entry checks each')
if __name__=='__main__':
    main(Path(sys.argv[1]))
