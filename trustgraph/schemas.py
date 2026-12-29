"""Machine-readable input contracts, not example topology or application data."""
from .model import KINDS,EDGE_KINDS,DEFAULT_POLICY
ID={'type':'string','pattern':'^[A-Za-z0-9][A-Za-z0-9_.:-]{0,95}$'}
TEXT={'type':'string','minLength':1,'maxLength':160}
SCOPES={'type':'array','items':{'type':'string','minLength':1,'maxLength':96},'maxItems':32,'uniqueItems':True}
BOOL={'type':'boolean'}
def integer(lo,hi):return dict(type='integer',minimum=lo,maximum=hi)
def obj(required,properties):return dict(type='object',required=required,properties=properties,additionalProperties=False)
ZONE=obj(['id','tier'],dict(id=ID,tier=integer(0,3),external=BOOL,label=TEXT))
NODE=obj(['id','kind','zone'],dict(id=ID,kind={'enum':sorted(KINDS)},zone=ID,label=TEXT,scopes=SCOPES,sensitivity=integer(0,3),impact=integer(0,3),entry=BOOL))
CONTEXT=dict(type='object',additionalProperties={'type':'string','minLength':1,'maxLength':96},maxProperties=8)
EDGE=obj(['id','source','target','kind'],dict(id=ID,source=ID,target=ID,kind={'enum':sorted(EDGE_KINDS)},scopes=SCOPES,cost=integer(1,1000000),revocable=BOOL,not_before={'type':['string','null'],'format':'date-time'},expires_at={'type':['string','null'],'format':'date-time'},approval={'type':['string','null']},context=CONTEXT))
TOPOLOGY=obj(['version','name','zones','nodes','edges'],dict(version={'const':1},name={'type':'string','minLength':1,'maxLength':120},zones=dict(type='array',items=ZONE,minItems=1,maxItems=32),nodes=dict(type='array',items=NODE,minItems=1,maxItems=128),edges=dict(type='array',items=EDGE,maxItems=512)))
PAIR=dict(type='array',items=ID,minItems=2,maxItems=2)
POLICY=obj(['version'],dict(version={'const':1},max_delegation_hops=integer(1,16),min_entry_tier=integer(0,3),sensitive_threshold=integer(1,3),forbidden_crossings=dict(type='array',items=PAIR,maxItems=32),denied_scopes=SCOPES,required_paths=dict(type='array',items=PAIR,maxItems=32),block_severity={'enum':['LOW','MEDIUM','HIGH','CRITICAL']},require_gpu=BOOL))
ROUTE_RULE=obj(['id','source','target','mode','effect'],dict(id=ID,source=ID,target=ID,mode={'enum':['authority','data','delegation']},effect={'enum':['deny','require_via']},scope={'type':'string','minLength':1,'maxLength':96},via=dict(type='array',items=ID,minItems=1,maxItems=16,uniqueItems=True),severity={'enum':['LOW','MEDIUM','HIGH','CRITICAL']}))
SCOPE_COMBINATION=obj(['id','scopes'],dict(id=ID,scopes=dict(SCOPES,minItems=2,maxItems=8),actors=dict(type='array',items=ID,minItems=1,maxItems=32,uniqueItems=True),severity={'enum':['LOW','MEDIUM','HIGH','CRITICAL']}))
POLICY['properties'].update(route_rules=dict(type='array',items=ROUTE_RULE,maxItems=32),scope_combinations=dict(type='array',items=SCOPE_COMBINATION,maxItems=32))
CAPABILITY_BOUNDARY=obj(['id','actors','targets','scopes'],dict(id=ID,actors=dict(type='array',items=ID,minItems=1,maxItems=32,uniqueItems=True),targets=dict(type='array',items=ID,minItems=1,maxItems=64,uniqueItems=True),scopes=dict(SCOPES,minItems=1,maxItems=8),severity={'enum':['LOW','MEDIUM','HIGH','CRITICAL']}))
POLICY['properties']['capability_boundaries']=dict(type='array',items=CAPABILITY_BOUNDARY,maxItems=32)
TRACE=obj(['id','time','edge','source','target','scope'],dict(id=ID,time={'type':'string','format':'date-time'},edge=ID,source=ID,target=ID,scope={'type':'string','minLength':1,'maxLength':96},approvals=dict(type='array',items=ID,maxItems=64,uniqueItems=True),context=CONTEXT,outcome={'enum':['attempted','allowed','denied']}))
CAUSAL=obj(TRACE['required']+['session'],dict(TRACE['properties'],session=ID,caused_by={'type':['string','null']}))
ASSERTION=obj(['id','source','target','reachable'],dict(id=ID,source=ID,target=ID,reachable=BOOL,mode={'enum':['authority','data','delegation']},scope={'type':'string','minLength':1,'maxLength':96},max_hops=integer(0,128),via=dict(type='array',items=ID,maxItems=16,uniqueItems=True)))
CONTRACT=obj(['version','assertions'],dict(version={'const':1},assertions=dict(type='array',items=ASSERTION,minItems=1,maxItems=32)))
SCENARIO=obj(['id'],dict(id=ID,at={'type':'string','format':'date-time'},approvals=dict(type='array',items=ID,maxItems=64,uniqueItems=True),context=CONTEXT))
ACCESS_REQUEST=obj(['id','source','target','scope'],dict(id=ID,source=ID,target=ID,scope={'type':'string','minLength':1,'maxLength':96}))
MERGE_RESOLUTION=obj(['kind','id','take'],dict(kind={'enum':['zones','nodes','edges']},id=ID,take={'enum':['base','left','right','delete']}))
LIFETIME_CHANGE=obj(['edge'],dict(edge=ID,not_before={'type':'string','format':'date-time'},expires_at={'type':'string','format':'date-time'}))
LIFETIME_CHANGE['minProperties']=2
ABLATION_CONTROL=obj(['collection','id'],dict(collection={'enum':['route_rules','scope_combinations','capability_boundaries','denied_scopes']},id={'type':'string','minLength':1,'maxLength':96}))
CONTROL_CHANGE=obj(['edge'],dict(edge=ID,approval=ID,context=dict(CONTEXT,minProperties=1)))
CONTROL_CHANGE['minProperties']=2
ASSERTION_SELECTOR=obj(['kind','id'],dict(kind={'enum':['approval','context']},id=ID))
FAILURE_SELECTOR=obj(['kind','id'],dict(kind={'enum':['node','edge']},id=ID))
FAILURE_ROUTE=obj(['source','target'],dict(source=ID,target=ID,mode={'enum':['authority','data','delegation']},scope={'type':'string','minLength':1,'maxLength':96}))
SCHEMA_KINDS=['topology','policy','trace-event','causal-event','graph-contract','scenarios','access-requests','capability-boundaries','merge-resolutions','lifetime-changes','ablation-controls','control-changes','assertion-selectors','failure-sweep']
CAPABILITY_ITEM=obj(['target','scope'],dict(target=ID,scope={'type':'string','minLength':1,'maxLength':96}))
CAPABILITY_COMBINATION=obj(['id','requires'],dict(id=ID,requires=dict(type='array',items=CAPABILITY_ITEM,minItems=2,maxItems=8),actors=dict(type='array',items=ID,minItems=1,maxItems=32,uniqueItems=True),severity={'enum':['LOW','MEDIUM','HIGH','CRITICAL']}))
EDGE_REQUIREMENT=obj(['id','edge_kinds'],dict(id=ID,edge_kinds=dict(type='array',items={'enum':sorted(EDGE_KINDS)},minItems=1,maxItems=len(EDGE_KINDS),uniqueItems=True),source_zones=dict(type='array',items=ID,minItems=1,maxItems=32,uniqueItems=True),target_zones=dict(type='array',items=ID,minItems=1,maxItems=32,uniqueItems=True),require_approval=BOOL,require_expiry=BOOL,max_lifetime_seconds=integer(1,31536000),required_context=CONTEXT,severity={'enum':['LOW','MEDIUM','HIGH','CRITICAL']}))
POLICY['properties'].update(edge_requirements=dict(type='array',items=EDGE_REQUIREMENT,maxItems=32),capability_combinations=dict(type='array',items=CAPABILITY_COMBINATION,maxItems=32))
ABLATION_CONTROL['properties']['collection']['enum']+=['edge_requirements','capability_combinations']
from .runbooks import STAGES
RUNBOOK_STAGE=obj(['id','operation','input'],dict(id=ID,operation={'enum':sorted(STAGES)},input=dict(type='object')))
RUNBOOK=obj(['version','stages'],dict(version={'const':1},stages=dict(type='array',items=RUNBOOK_STAGE,minItems=1,maxItems=16)))
TYPED_TABLES=obj(['format','name','tables'],dict(format={'const':'trustgraph-json-cell-csv-v1'},name={'type':'string','minLength':1,'maxLength':120},tables=obj(['zones','nodes','edges'],{key:dict(type='string',maxLength=8388608) for key in ['zones','nodes','edges']})))
SCHEMA_KINDS+=['permit-request','runbook','edge-requirements','capability-combinations','typed-tables','disappearance-selectors','context-comparison']
EVENT_SELECTOR=obj(['basis'],dict(basis={'enum':['all','modeled_allowed','reported_allowed']},edge=ID,source=ID,target=ID,scope={'type':'string','minLength':1,'maxLength':96},session=ID))
EVENT_RULE_COMMON=dict(id=ID,kind={'enum':['count','require_approval','require_context','preceded_by']},selector=EVENT_SELECTOR,min_matches=integer(0,8000))
EVENT_RULES=[]
for _kind,_required,_properties in [
    ('count',[],dict(minimum=integer(0,8000),maximum=integer(0,8000),group_by={'enum':['all','session','source','target','edge']})),
    ('require_approval',['approval'],dict(approval=ID)),('require_context',['context'],dict(context=dict(CONTEXT,minProperties=1))),
    ('preceded_by',['prior','same_session'],dict(prior=EVENT_SELECTOR,same_session=BOOL,max_age_seconds=integer(1,86400)))]:
    _rule=obj(['id','kind','selector']+_required,dict(EVENT_RULE_COMMON,**_properties));_rule['properties']['kind']={'const':_kind}
    if _kind=='count':_rule['anyOf']=[dict(required=['minimum']),dict(required=['maximum'])]
    EVENT_RULES.append(_rule)
EVENT_CONTRACT=obj(['version','rules'],dict(version={'const':1},rules=dict(type='array',items={'oneOf':EVENT_RULES},minItems=1,maxItems=32)))
EVENT_CASE=obj(['id','snapshot','reports'],dict(id=ID,snapshot=ID,reports=dict(type='array',items=ID,minItems=1,maxItems=16,uniqueItems=True)))
TRUST_BUDGET=obj(['id','actors','scopes','maximum_targets'],dict(id=ID,actors=dict(type='array',items=ID,minItems=1,maxItems=32,uniqueItems=True),scopes=dict(SCOPES,minItems=1,maxItems=8),maximum_targets=integer(0,128),target_kinds=dict(type='array',items={'enum':['tool','resource','sink']},minItems=1,maxItems=3,uniqueItems=True),severity={'enum':['LOW','MEDIUM','HIGH','CRITICAL']}))
POLICY['properties']['trust_budgets']=dict(type='array',items=TRUST_BUDGET,maxItems=32)
ABLATION_CONTROL['properties']['collection']['enum'].append('trust_budgets')
NODE_CONTAINMENT=obj(['routes','candidates'],dict(routes=dict(type='array',items=FAILURE_ROUTE,minItems=1,maxItems=16),candidates=dict(type='array',items=obj(['node','cost'],dict(node=ID,cost=integer(1,1000000))),minItems=1,maxItems=12),max_nodes=integer(1,4),protected=dict(type='array',items=ID,maxItems=32,uniqueItems=True),required=dict(type='array',items=obj(['source','target'],dict(source=ID,target=ID,scope={'type':'string','minLength':1,'maxLength':96})),maxItems=32)))
SCHEMA_KINDS+=['event-selector','event-contract','event-suite','trust-budgets','node-containment','reference-names']
def schema(kind):
    values={'topology':TOPOLOGY,'policy':POLICY,'trace-event':TRACE,'causal-event':CAUSAL,'graph-contract':CONTRACT,'scenarios':dict(type='array',items=SCENARIO,minItems=1,maxItems=32)}
    values.update({'access-requests':dict(type='array',items=ACCESS_REQUEST,minItems=1,maxItems=64),'capability-boundaries':dict(type='array',items=CAPABILITY_BOUNDARY,minItems=1,maxItems=32),'merge-resolutions':dict(type='array',items=MERGE_RESOLUTION,maxItems=672),'lifetime-changes':dict(type='array',items=LIFETIME_CHANGE,minItems=1,maxItems=32),'ablation-controls':dict(type='array',items=ABLATION_CONTROL,minItems=1,maxItems=32)})
    values.update({'control-changes':dict(type='array',items=CONTROL_CHANGE,minItems=1,maxItems=32),'assertion-selectors':dict(type='array',items=ASSERTION_SELECTOR,minItems=1,maxItems=32),'failure-sweep':obj(['routes','failures'],dict(routes=dict(type='array',items=FAILURE_ROUTE,minItems=1,maxItems=16),failures=dict(type='array',items=FAILURE_SELECTOR,minItems=1,maxItems=16)))})
    values.update({'permit-request':ACCESS_REQUEST,'runbook':RUNBOOK,'edge-requirements':dict(type='array',items=EDGE_REQUIREMENT,minItems=1,maxItems=32),'capability-combinations':dict(type='array',items=CAPABILITY_COMBINATION,minItems=1,maxItems=32),'typed-tables':TYPED_TABLES,'disappearance-selectors':dict(type='array',items=FAILURE_SELECTOR,minItems=1,maxItems=32),'context-comparison':obj(['baseline','candidate'],dict(baseline=obj([],dict(at={'type':'string','format':'date-time'},approvals=dict(type='array',items=ID,maxItems=64,uniqueItems=True),context=CONTEXT)),candidate=obj([],dict(at={'type':'string','format':'date-time'},approvals=dict(type='array',items=ID,maxItems=64,uniqueItems=True),context=CONTEXT)),requests=dict(type='array',items=ACCESS_REQUEST,minItems=1,maxItems=64)))})
    values.update({'event-selector':EVENT_SELECTOR,'event-contract':EVENT_CONTRACT,'event-suite':dict(type='array',items=EVENT_CASE,minItems=1,maxItems=8),'trust-budgets':dict(type='array',items=TRUST_BUDGET,minItems=1,maxItems=32),'node-containment':NODE_CONTAINMENT,'reference-names':dict(type='array',items=ID,minItems=1,maxItems=8,uniqueItems=True)})
    if kind not in values:raise ValueError('Unknown schema')
    return {'$schema':'https://json-schema.org/draft/2020-12/schema','title':'Trust Graph '+kind,**values[kind]}
