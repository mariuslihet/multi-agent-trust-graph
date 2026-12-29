"""Strict data schema; topology declarations are assertions, not runtime discovery."""
import re
from .common import Error,canonical,clean_text,parse_json,timestamp,SECRET

ACTORS={'agent','identity','role'}
KINDS=ACTORS|{'tool','resource','sink'}
EDGE_KINDS={'DELEGATES_TO','INVOKES','READS','WRITES','SHARES_MEMORY','SHARES_WITH','ROUTES_TO','ASSUMES_ROLE','GRANTS'}
AUTH={'DELEGATES_TO','INVOKES','READS','WRITES','SHARES_MEMORY','ASSUMES_ROLE','GRANTS'}

def ident(value):
    if not isinstance(value,str) or not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_.:-]{0,95}',value) or SECRET.search(value):raise Error('SCHEMA','IDs must use 1–96 letters, digits, dot, colon, underscore or dash and cannot contain credentials')
    return value
def integer(value,lo,hi,name):
    if type(value)is not int or not lo<=value<=hi:raise Error('SCHEMA',name+' is outside its integer bounds')
    return value
def boolean(value):
    if type(value)is not bool:raise Error('SCHEMA','Use an actual boolean')
    return value
def fields(value,required,optional=()):
    if not isinstance(value,dict) or not set(required)<=set(value) or set(value)-set(required)-set(optional):raise Error('SCHEMA','Missing or unknown fields; expected '+', '.join(sorted(set(required)|set(optional))))
def strings(value,limit=32):
    if not isinstance(value,list) or len(value)>limit:raise Error('SCHEMA','Expected a bounded string list')
    result=[clean_text(x,'list value',96) for x in value]
    if len(set(result))!=len(result):raise Error('SCHEMA','Duplicate list value')
    return sorted(result)

def parse(raw,filename='topology.json'):
    if len(raw)>1048576:raise Error('SIZE','Maximum topology input is 1 MiB')
    try:text=raw.decode('utf-8-sig')
    except UnicodeError:raise Error('PARSE','Use UTF-8 data')
    if SECRET.search(text):raise Error('CREDENTIAL','Credential-shaped text is not accepted in topology or policy inputs')
    if filename.lower().endswith('.graphml'):
        value=graphml(text)
    elif filename.lower().endswith(('.yaml','.yml')):
        import yaml
        class Loader(yaml.SafeLoader):
            def __init__(self,stream):super().__init__(stream);self.depth=0;self.total=0
            def compose_node(self,parent,index):
                self.depth+=1;self.total+=1
                try:
                    if self.depth>32 or self.total>20000 or self.check_event(yaml.AliasEvent):raise Error('PARSE','YAML aliases or parsing limits are not allowed')
                    return super().compose_node(parent,index)
                finally:self.depth-=1
            def construct_mapping(self,node,deep=False):
                result={}
                for k,v in node.value:
                    key=self.construct_object(k,deep=deep)
                    if not isinstance(key,str) or key in result or key=='<<':raise Error('PARSE','Duplicate, merged or non-text YAML key')
                    result[key]=self.construct_object(v,deep=deep)
                return result
        # Timestamps stay explicit strings and are validated below.
        Loader.yaml_implicit_resolvers={k:[x for x in v if x[0]!='tag:yaml.org,2002:timestamp'] for k,v in Loader.yaml_implicit_resolvers.items()}
        try:value=yaml.load(text,Loader=Loader)
        except (yaml.YAMLError,RecursionError) as e:raise Error('PARSE',str(e)) from e
    else:value=parse_json(text)
    return value

def graphml(text):
    from xml.etree import ElementTree as ET
    if re.search(r'<!\s*(DOCTYPE|ENTITY)',text,re.I):raise Error('PARSE','GraphML entity and document declarations are refused')
    try:root=ET.fromstring(text)
    except ET.ParseError as error:raise Error('PARSE','Invalid GraphML') from error
    ns='{http://graphml.graphdrawing.org/xmlns}'
    if root.tag!=ns+'graphml':raise Error('PARSE','Use the GraphML namespace')
    graphs=root.findall(ns+'graph')
    if len(graphs)!=1 or graphs[0].get('edgedefault')!='directed':raise Error('PARSE','One directed GraphML graph is required')
    g=graphs[0]
    if g.findall('.//'+ns+'graph'):raise Error('PARSE','Nested GraphML is not supported')
    def properties(element,key):
        matches=[d for d in element.findall(ns+'data') if d.get('key')==key]
        if len(matches)!=1 or not matches[0].text:raise Error('PARSE','GraphML must preserve the Trust Graph metadata keys; generic properties are not guessed')
        return parse_json(matches[0].text)
    value=properties(g,'graph-metadata')
    if not isinstance(value,dict) or set(value)!={'version','name','zones'}:raise Error('PARSE','Invalid GraphML graph metadata')
    value['nodes']=[];value['edges']=[]
    for element in g.findall(ns+'node'):
        item=properties(element,'node-properties')
        if not isinstance(item,dict) or element.get('id')!='n.'+str(item.get('id')):raise Error('PARSE','GraphML node identity differs from its properties')
        value['nodes'].append(item)
    for element in g.findall(ns+'edge'):
        item=properties(element,'edge-properties')
        if not isinstance(item,dict) or element.get('id')!='e.'+str(item.get('id')) or element.get('source')!='n.'+str(item.get('source')) or element.get('target')!='n.'+str(item.get('target')):raise Error('PARSE','GraphML edge differs from its typed properties')
        value['edges'].append(item)
    return value

def topology(value):
    fields(value,{'version','name','zones','nodes','edges'})
    if type(value['version'])is not int or value['version']!=1:raise Error('SCHEMA','Topology version must be 1')
    name=clean_text(value['name'],'Topology name',120)
    for key,limit in [('zones',32),('nodes',128),('edges',512)]:
        if not isinstance(value[key],list) or not (0 if key=='edges' else 1)<=len(value[key])<=limit:raise Error('SCHEMA','Invalid '+key+' count')
    zones={};nodes={};edges={}
    for z in value['zones']:
        fields(z,{'id','tier'},{'external','label'});i=ident(z['id'])
        if i in zones:raise Error('SCHEMA','Duplicate zone ID')
        zones[i]=dict(id=i,tier=integer(z['tier'],0,3,'Trust tier'),external=boolean(z.get('external',False)),label=clean_text(z.get('label',i),'Zone label'))
    for n in value['nodes']:
        fields(n,{'id','kind','zone'},{'label','scopes','sensitivity','impact','entry'});i=ident(n['id'])
        if i in nodes or n['kind'] not in KINDS or n['zone'] not in zones:raise Error('SCHEMA','Duplicate node, unknown kind or zone')
        nodes[i]=dict(id=i,kind=n['kind'],zone=n['zone'],label=clean_text(n.get('label',i),'Node label'),scopes=strings(n.get('scopes',[])),sensitivity=integer(n.get('sensitivity',0),0,3,'Sensitivity'),impact=integer(n.get('impact',0),0,3,'Impact'),entry=boolean(n.get('entry',False)))
    for e in value['edges']:
        fields(e,{'id','source','target','kind'},{'scopes','cost','revocable','not_before','expires_at','approval','context'});i=ident(e['id'])
        if i in edges or e['kind'] not in EDGE_KINDS or e['source'] not in nodes or e['target'] not in nodes:raise Error('SCHEMA','Duplicate edge, unknown kind or endpoint')
        a=nodes[e['source']]['kind'];b=nodes[e['target']]['kind'];k=e['kind']
        allowed=(k=='DELEGATES_TO' and a in ACTORS and b in ACTORS or k=='INVOKES' and a in ACTORS and b=='tool' or k=='READS' and a in ACTORS|{'tool'} and b=='resource' or k=='WRITES' and a in ACTORS|{'tool'} and b in {'resource','sink'} or k=='SHARES_MEMORY' and a in ACTORS and b=='resource' or k=='ASSUMES_ROLE' and a=='agent' and b in {'identity','role'} or k=='GRANTS' and a in {'identity','role'} and b in ACTORS|{'tool','resource'} or k in {'ROUTES_TO','SHARES_WITH'})
        if not allowed:raise Error('SCHEMA','Relationship endpoints do not match '+k)
        context=e.get('context',{})
        if not isinstance(context,dict) or len(context)>8:raise Error('SCHEMA','At most eight context labels')
        context={ident(key):clean_text(v,'Context label',96) for key,v in context.items()}
        start=e.get('not_before');end=e.get('expires_at');approval=e.get('approval')
        if start is not None:timestamp(start)
        if end is not None:timestamp(end)
        if start and end and timestamp(start)>=timestamp(end):raise Error('SCHEMA','Edge window must have positive duration')
        if approval is not None:ident(approval)
        edges[i]=dict(id=i,source=e['source'],target=e['target'],kind=k,scopes=strings(e.get('scopes',['*'])),cost=integer(e.get('cost',1),1,1000000,'Revocation cost'),revocable=boolean(e.get('revocable',True)),not_before=start,expires_at=end,approval=approval,context=context)
    scope_names={scope for item in [*nodes.values(),*edges.values()] for scope in item['scopes']}
    if len(scope_names)>128:raise Error('SCHEMA','At most 128 distinct scope names per topology')
    return dict(version=1,name=name,zones=[zones[x] for x in sorted(zones)],nodes=[nodes[x] for x in sorted(nodes)],edges=[edges[x] for x in sorted(edges)])

DEFAULT_POLICY=dict(version=1,max_delegation_hops=4,min_entry_tier=1,sensitive_threshold=2,forbidden_crossings=[],denied_scopes=[],required_paths=[],block_severity='HIGH',require_gpu=False)
def policy_scopes(value):
    result=set(value.get('denied_scopes',[]))
    result.update(r['scope'] for r in value.get('route_rules',[]) if 'scope' in r)
    for row in value.get('scope_combinations',[]):result.update(row['scopes'])
    for row in value.get('capability_boundaries',[]):result.update(row['scopes'])
    for row in value.get('capability_combinations',[]):result.update(item['scope'] for item in row['requires'])
    for row in value.get('trust_budgets',[]):result.update(row['scopes'])
    return result

def policy(value=None):
    value=DEFAULT_POLICY if value is None else value;fields(value,{'version'},set(DEFAULT_POLICY)-{'version'}|{'route_rules','scope_combinations','capability_boundaries','edge_requirements','capability_combinations','trust_budgets'})
    result=dict(DEFAULT_POLICY,**value)
    if type(result['version'])is not int or result['version']!=1:raise Error('POLICY','Policy version must be 1')
    integer(result['max_delegation_hops'],1,16,'Delegation depth');integer(result['min_entry_tier'],0,3,'Entry tier');integer(result['sensitive_threshold'],1,3,'Sensitive threshold')
    if result['block_severity'] not in {'LOW','MEDIUM','HIGH','CRITICAL'}:raise Error('POLICY','Unknown severity')
    boolean(result['require_gpu']);result['denied_scopes']=strings(result['denied_scopes'])
    for key in ['forbidden_crossings','required_paths']:
        if not isinstance(result[key],list) or len(result[key])>32:raise Error('POLICY','Bounded path/crossing list required')
        for pair in result[key]:
            if not isinstance(pair,list) or len(pair)!=2:raise Error('POLICY','Use pairs of IDs')
            for x in pair:ident(x)
    for collection in ['route_rules','scope_combinations','capability_boundaries']:
        if collection not in result:continue
        rows=result[collection]
        if not isinstance(rows,list) or len(rows)>32:raise Error('POLICY','At most 32 '+collection+' constraints')
        normalized=[];seen=set()
        for row in rows:
            if collection=='route_rules':
                fields(row,{'id','source','target','mode','effect'},{'scope','via','severity'});r=dict(row,severity=row.get('severity','HIGH'))
                ident(r['source']);ident(r['target'])
                if r['source']==r['target'] or r['mode'] not in {'authority','data','delegation'} or r['effect'] not in {'deny','require_via'}:raise Error('POLICY','Invalid route constraint endpoints, projection or effect')
                if 'scope' in r:
                    clean_text(r['scope'],'Policy scope',96)
                    if r['scope']=='*':raise Error('POLICY','Use a concrete scope or omit it for structural paths')
                if r['effect']=='require_via':
                    if not isinstance(r.get('via'),list) or not 1<=len(r['via'])<=16 or len(set(r['via']))!=len(r['via']):raise Error('POLICY','A mediation rule requires 1–16 distinct interior node IDs')
                    for n in r['via']:
                        ident(n)
                        if n in {r['source'],r['target']}:raise Error('POLICY','A mediation node must be interior to the requested route')
                elif 'via' in r:raise Error('POLICY','A deny rule does not accept mediation nodes')
            elif collection=='capability_boundaries':
                fields(row,{'id','actors','targets','scopes'},{'severity'})
                r=dict(row,severity=row.get('severity','HIGH'),scopes=strings(row['scopes'],8))
                if not r['scopes'] or '*' in r['scopes']:raise Error('POLICY','Capability boundaries require 1–8 concrete scopes')
                for key,maximum in [('actors',32),('targets',64)]:
                    values=r[key]
                    if not isinstance(values,list) or not 1<=len(values)<=maximum:raise Error('POLICY','Invalid capability-boundary '+key)
                    for value in values:ident(value)
                    if len(set(values))!=len(values):raise Error('POLICY','Duplicate capability-boundary '+key)
                    r[key]=sorted(values)
            else:
                fields(row,{'id','scopes'},{'severity','actors'});r=dict(row,scopes=strings(row['scopes'],8),severity=row.get('severity','HIGH'))
                if len(r['scopes'])<2 or '*' in r['scopes']:raise Error('POLICY','A toxic combination needs 2–8 concrete scopes')
                if 'actors' in r:
                    if not isinstance(r['actors'],list) or not 1<=len(r['actors'])<=32 or len(set(r['actors']))!=len(r['actors']):raise Error('POLICY','Use 1–32 distinct explicit actor IDs')
                    for actor in r['actors']:ident(actor)
                    r['actors']=sorted(r['actors'])
            ident(r['id'])
            if r['id'] in seen or r['severity'] not in {'LOW','MEDIUM','HIGH','CRITICAL'}:raise Error('POLICY','Duplicate rule ID or unknown severity')
            seen.add(r['id']);normalized.append(r)
        result[collection]=sorted(normalized,key=lambda r:r['id'])
    from .governance import normalize
    result.update(normalize(result))
    if 'trust_budgets' in result:
        from .trust_budgets import normalize as normalize_budgets
        result['trust_budgets']=normalize_budgets(result['trust_budgets'])
    return parse_json(canonical(result))
