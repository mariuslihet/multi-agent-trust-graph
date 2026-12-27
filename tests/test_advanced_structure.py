import copy
import pytest
from trustgraph.app import App
from trustgraph.common import Error
from advanced_inputs import internal_topology, put
from conftest import AT


def test_scc_condensation_matches_actual_mutual_reachability(tmp_path):
    app=App(tmp_path/'state')
    try:
        t=internal_topology();t['edges'] += [dict(id='ab',source='alice',target='bob',kind='DELEGATES_TO',scopes=['read']),dict(id='ba',source='bob',target='alice',kind='DELEGATES_TO',scopes=['read'])];s=put(app,t)
        p=app.scc_audit(s,mode='delegation',scope='read',at=AT)['payload']
        cyclic=[row for row in p['components'] if row['cyclic']]
        assert len(cyclic)==1 and cyclic[0]['nodes']==['alice','bob'] and cyclic[0]['internal_edges']==['ab','ba']
        _,g,_=app.graph(s,at=AT)
        membership={n:r['component'] for r in p['components'] for n in r['nodes']}
        for a in g.nodes:
            for b in g.nodes:
                assert (membership[a]==membership[b])==(g.shortest(a,b,'delegation','read') is not None and g.shortest(b,a,'delegation','read') is not None)
        assert not any(row['cyclic'] for row in app.scc_audit(s,mode='delegation',scope='send',at=AT)['payload']['components'])
    finally:app.close()


def test_zone_analysis_does_not_invent_transitive_routes_from_quotient_edges(tmp_path):
    app=App(tmp_path/'state')
    try:
        t=dict(version=1,name='Declared disconnected zone-route test',zones=[dict(id=z,tier=2) for z in ['a','b','c']],nodes=[dict(id=n,kind='agent',zone=z) for n,z in [('a1','a'),('b1','b'),('b2','b'),('c1','c')]],edges=[dict(id='a-b',source='a1',target='b1',kind='DELEGATES_TO'),dict(id='b-c',source='b2',target='c1',kind='DELEGATES_TO')]);s=put(app,t)
        p=app.zone_audit(s,mode='delegation',at=AT)['payload']
        assert {(r['source_zone'],r['target_zone']) for r in p['direct_crossings']}=={('a','b'),('b','c')}
        assert not any(r['source_zone']=='a' and r['target_zone']=='c' for r in p['reachable_zone_pairs'])
        t['edges'].append(dict(id='bridge',source='b1',target='b2',kind='DELEGATES_TO'));connected=put(app,t)
        q=app.zone_audit(connected,mode='delegation',at=AT)['payload']
        route=next(r for r in q['reachable_zone_pairs'] if r['source_zone']=='a' and r['target_zone']=='c')
        assert route['witness']['edges']==['a-b','bridge','b-c']
    finally:app.close()


def test_coalitions_are_exact_selected_actor_capability_unions(tmp_path):
    app=App(tmp_path/'state')
    try:
        t=internal_topology();s=put(app,t)
        p=app.coalition_audit(s,['alice','bob'],['read','send'],at=AT)['payload']
        assert p['search_complete'] and p['minimum_members']==2 and p['coalitions']==[['alice','bob']]
        assert all(row['capabilities'][0]['witness']['hops']==1 for row in p['actor_capabilities'])
        q=app.coalition_audit(s,['alice','bob'],['read','send'],max_members=1,at=AT)['payload']
        assert q['search_complete'] and q['minimum_members'] is None
        t['edges'].append(dict(id='delegate',source='alice',target='bob',kind='DELEGATES_TO'));both=put(app,t)
        assert app.coalition_audit(both,['alice','bob'],['read','send'],at=AT)['payload']['minimum_members']==1
        assert app.coalition_audit(s,['alice','bob'],['read','send'],targets=['reader'],at=AT)['payload']['minimum_members'] is None
    finally:app.close()


@pytest.mark.parametrize('which',['scc','zone','coalition'])
def test_structure_operations_reject_unsupported_context_and_endpoints(tmp_path,which):
    app=App(tmp_path/'state')
    try:
        s=put(app,internal_topology())
        with pytest.raises(Error):
            if which=='scc':app.scc_audit(s,mode='imaginary',at=AT)
            elif which=='zone':app.zone_audit(s,removed=['read-call'],at=AT)
            else:app.coalition_audit(s,['reader'],['read'],at=AT)
    finally:app.close()
