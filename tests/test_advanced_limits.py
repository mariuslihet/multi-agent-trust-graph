import json,threading
from datetime import timedelta
import pytest
from trustgraph.app import App
from trustgraph.common import Error,timestamp
from advanced_inputs import internal_topology, put, request
from conftest import AT


def test_access_windows_reject_oversized_interval_count_without_partial_success(tmp_path):
    app=App(tmp_path/'state')
    try:
        t=internal_topology()
        for i in range(66):t['edges'].append(dict(id='future'+str(i),source='alice',target='reader',kind='INVOKES',not_before=(timestamp(AT)+timedelta(seconds=i+1)).isoformat()))
        s=put(app,t)
        with pytest.raises(Error,match='64 exact'):app.access_windows(s,[request()],AT,(timestamp(AT)+timedelta(seconds=100)).isoformat())
        assert app.store.count('access_windows')==0
    finally:app.close()


def colored_capability_topology(colors,assignments):
    t=dict(version=1,name='Explicit bounded coalition security test',zones=[dict(id='internal',tier=2)],nodes=[],edges=[])
    actors=[]
    for i,color in enumerate(assignments):
        actor='actor'+str(i);actors.append(actor)
        t['nodes'].append(dict(id=actor,kind='agent',zone='internal',scopes=[colors[color]]))
        t['edges'].append(dict(id='grant'+str(i),source=actor,target='tool'+str(color),kind='INVOKES',scopes=[colors[color]]))
    for i,color in enumerate(colors):t['nodes'].append(dict(id='tool'+str(i),kind='tool',zone='internal',scopes=[color]))
    return t,actors


def test_coalition_output_bound_never_claims_exhaustive_enumeration(tmp_path):
    app=App(tmp_path/'state')
    try:
        t,actors=colored_capability_topology(['read','send','admin'],[0]*7+[1]*7+[2]*6);s=put(app,t)
        p=app.coalition_audit(s,actors,['read','send','admin'],max_members=3,at=AT)['payload']
        assert p['minimum_members']==3 and len(p['coalitions'])==128 and not p['search_complete']
        from trustgraph.workflow_support import source_blocks_review
        assert source_blocks_review(p)
    finally:app.close()


def test_coalition_search_bound_does_not_invent_impossibility(tmp_path):
    app=App(tmp_path/'state')
    try:
        scopes=['cap'+str(i) for i in range(8)]
        t,actors=colored_capability_topology(scopes,[i for i in range(8) for _ in range(3 if i<4 else 2)]);s=put(app,t)
        p=app.coalition_audit(s,actors,scopes,max_members=8,at=AT)['payload']
        assert p['minimum_members'] is None and not p['search_complete'] and p['combinations_examined']==50000
        # Restricting to one actual actor per capability makes the existing cover provable.
        selected=[]
        for scope in scopes:
            selected.append(next(n['id'] for n in t['nodes'] if n['kind']=='agent' and n['scopes']==[scope]))
        q=app.coalition_audit(s,selected,scopes,max_members=8,at=AT)['payload']
        assert q['search_complete'] and q['minimum_members']==8
    finally:app.close()


def test_failure_sweep_evaluates_all_696_selected_cases(tmp_path):
    app=App(tmp_path/'state')
    try:
        t=internal_topology()
        for i in range(16):t['nodes'].append(dict(id='unused'+str(i),kind='tool',zone='internal'))
        s=put(app,t)
        p=app.failure_sweep(s,[dict(source='alice',target='reader')],[dict(kind='node',id='unused'+str(i)) for i in range(16)],max_failures=3,at=AT)['payload']
        assert len(p['cases'])==696 and p['passed'] and not p['minimal_breaking_sets']
    finally:app.close()


@pytest.mark.parametrize('bad',[False,0,'',{}])
@pytest.mark.parametrize('operation',['control','lifetime','merge'])
def test_optional_advanced_inputs_are_never_silently_discarded(tmp_path,bad,operation):
    app=App(tmp_path/'state')
    try:
        t=internal_topology();s=put(app,t)
        with pytest.raises(Error):
            if operation=='control':app.control_plan(s,[dict(edge='read-call',approval='reviewed')],required=bad,at=AT)
            elif operation=='lifetime':app.lifetime_plan(s,[dict(edge='read-call',expires_at='2027-01-01T00:00:00Z')],required=bad,at=AT)
            else:app.merge_plan(s,put(app,t),put(app,t),'Invalid resolution value',resolutions=bad,at=AT)
        assert app.store.count('control_plan')==app.store.count('lifetime_plan')==app.store.count('merge_plan')==0
    finally:app.close()
