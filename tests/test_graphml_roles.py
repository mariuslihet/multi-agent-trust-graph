import json
import pytest
from trustgraph.app import App
from trustgraph.common import Error
from trustgraph.model import parse,topology,policy
from trustgraph.graph import Graph,analyze
from conftest import AT

def test_full_graphml_round_trip_preserves_temporal_and_scope_properties(topology_value,tmp_path):
    topology_value['edges'][0].update(approval='grant',context={'purpose':'operator'},cost=17,not_before=AT,expires_at='2026-12-26T00:00:00Z',revocable=False)
    app=App(tmp_path/'state')
    try:
        s=app.ingest(raw=json.dumps(topology_value).encode(),filename='actual-test.json');raw,_=app.export(s['id'],'graphml');copy=app.ingest(raw=raw,filename='actual-export.graphml')
        assert copy['payload']['topology']==s['payload']['topology']
        changed=raw.replace(b'source="n.entry"',b'source="n.worker"',1)
        with pytest.raises(Error,match='differs'):parse(changed,'tampered.graphml')
    finally:app.close()

@pytest.mark.parametrize('raw',[b'<!DOCTYPE graphml [<!ENTITY x "x">]><graphml/>',b'<graphml/>',b'<bad',b'<graphml xmlns="http://graphml.graphdrawing.org/xmlns"><graph edgedefault="directed"/></graphml>'])
def test_graphml_external_entities_and_ambiguous_documents_refused(raw):
    with pytest.raises(Error):parse(raw,'input.graphml')

def test_role_identity_chain_and_forbidden_scopes(topology_value):
    topology_value['nodes'].append(dict(id='role',kind='role',zone='worker',scopes=['admin']))
    topology_value['edges'].extend([dict(id='assume',source='entry',target='role',kind='ASSUMES_ROLE',scopes=['admin']),dict(id='grant',source='role',target='admin',kind='GRANTS',scopes=['admin'])])
    g=Graph(topology(topology_value),AT)
    assert g.shortest('entry','role')['edges']==['assume']
    r=analyze(g,policy(dict(version=1,denied_scopes=['admin'])))
    assert any(f['kind']=='FORBIDDEN_SCOPE_REACHABILITY' and f['subject']==['entry','admin'] for f in r['findings'])

def test_no_credentials_hidden_in_yaml_comments(topology_value):
    import yaml
    raw=('# password=must-not-be-persisted\n'+yaml.safe_dump(topology_value)).encode()
    with pytest.raises(Error,match='Credential'):parse(raw,'input.yaml')

def test_credential_shaped_ids_are_refused_in_direct_revision_inputs(topology_value):
    topology_value['edges'][0]['id']='sk-'+'a'*28
    with pytest.raises(Error,match='credentials'):topology(topology_value)
