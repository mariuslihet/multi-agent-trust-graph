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
TRACE=obj(['id','time','edge','source','target','scope'],dict(id=ID,time={'type':'string','format':'date-time'},edge=ID,source=ID,target=ID,scope={'type':'string','minLength':1,'maxLength':96},approvals=dict(type='array',items=ID,maxItems=64,uniqueItems=True),context=CONTEXT,outcome={'enum':['attempted','allowed','denied']}))
CAUSAL=obj(TRACE['required']+['session'],dict(TRACE['properties'],session=ID,caused_by={'type':['string','null']}))
ASSERTION=obj(['id','source','target','reachable'],dict(id=ID,source=ID,target=ID,reachable=BOOL,mode={'enum':['authority','data','delegation']},scope={'type':'string','minLength':1,'maxLength':96},max_hops=integer(0,128),via=dict(type='array',items=ID,maxItems=16,uniqueItems=True)))
CONTRACT=obj(['version','assertions'],dict(version={'const':1},assertions=dict(type='array',items=ASSERTION,minItems=1,maxItems=32)))
SCENARIO=obj(['id'],dict(id=ID,at={'type':'string','format':'date-time'},approvals=dict(type='array',items=ID,maxItems=64,uniqueItems=True),context=CONTEXT))
def schema(kind):
    values={'topology':TOPOLOGY,'policy':POLICY,'trace-event':TRACE,'causal-event':CAUSAL,'graph-contract':CONTRACT,'scenarios':dict(type='array',items=SCENARIO,minItems=1,maxItems=32)}
    if kind not in values:raise ValueError('Unknown schema')
    return {'$schema':'https://json-schema.org/draft/2020-12/schema','title':'Trust Graph '+kind,**values[kind]}
