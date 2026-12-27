import copy
import pytest
from trustgraph.app import App
from trustgraph.common import Error
from advanced_inputs import internal_topology, put, request
from conftest import AT


def test_access_diff_distinguishes_new_allow_and_lost_access(tmp_path):
    app=App(tmp_path/'state')
    try:
        t=internal_topology();before=put(app,t)
        a=copy.deepcopy(t);a['edges'].append(dict(id='new-send',source='alice',target='sender',kind='INVOKES',scopes=['send']));after=put(app,a)
        values=[request(),dict(id='actual-send',source='alice',target='sender',scope='send')]
        r=app.access_diff(before,after,values,at=AT)['payload']
        assert r['newly_allowed']==['actual-send'] and not r['newly_denied'] and r['decision']=='BLOCK'
        reversed_report=app.access_diff(after,before,values,at=AT)['payload']
        assert reversed_report['newly_denied']==['actual-send'] and reversed_report['decision']=='PASS'
        removed=copy.deepcopy(t);removed['edges']=removed['edges'][1:];removed['nodes']=[n for n in removed['nodes'] if n['id']!='reader'];candidate=put(app,removed)
        missing=app.access_diff(before,candidate,[request()],at=AT)['payload']
        assert missing['newly_denied']==['actual-read'] and missing['requests'][0]['after']['reasons']==['UNKNOWN_ENDPOINT']
        assert app._gpu is None
    finally:app.close()


def test_access_windows_exact_half_open_boundaries_and_microseconds(tmp_path):
    app=App(tmp_path/'state')
    try:
        t=internal_topology();t['edges'][0].update(not_before='2026-12-25T12:00:00.100000Z',expires_at='2026-12-25T12:00:00.300000Z');s=put(app,t)
        p=app.access_windows(s,[request()],AT,'2026-12-25T12:00:00.400000Z')['payload']
        assert [row['requests'][0]['decision'] for row in p['intervals']]==['DENY','ALLOW','DENY']
        assert p['request_totals']==[dict(id='actual-read',allowed_microseconds=200000,denied_microseconds=200000)]
        assert p['decision']=='BLOCK' and len(p['transitions'])==3
    finally:app.close()


def test_access_windows_and_contract_suite_never_fake_required_review(tmp_path):
    app=App(tmp_path/'state',manifest=tmp_path/'not-configured.json')
    try:
        s=put(app,internal_topology());app.set_policy(dict(version=1,require_gpu=True),0)
        windows=app.access_windows(s,[request()],AT,'2026-12-25T12:01:00Z')['payload']
        assert windows['decision']=='BLOCK' and windows['review_status']=='NOT_PERFORMED' and app._gpu is None
        c=app.contract_create(s,dict(version=1,assertions=[dict(id='read-path',source='alice',target='reader',reachable=True)]),'Actual requirements')
        suite=app.contract_suite([s],c['id'],[dict(id='actual-case')],at=AT)['payload']
        assert suite['passed'] and suite['decision']=='BLOCK' and app.gpu.process is None
        run=app.report(suite['reports'][0]);analysis=app.report(run['payload']['analysis'])
        assert analysis['payload']['review']['status']=='UNAVAILABLE'
    finally:app.close()


def test_contract_suite_retains_every_actual_run_and_history_order(tmp_path):
    app=App(tmp_path/'state')
    try:
        t=internal_topology();s=put(app,t)
        t['edges'][0]['expires_at']='2026-12-25T12:01:00Z';candidate=put(app,t)
        c=app.contract_create(s,dict(version=1,assertions=[dict(id='read-path',source='alice',target='reader',reachable=True)]),'Actual requirements')
        p=app.contract_suite([s,candidate],c['id'],[dict(id='before',at=AT),dict(id='after',at='2026-12-25T12:02:00Z')])['payload']
        assert len(p['reports'])==4 and not p['passed'] and p['cases'][-1]['decision']=='BLOCK'
        for identifier in p['reports']:assert app.report(identifier)['kind']=='contract_run'
        with pytest.raises(Error):app.contract_suite([s,candidate],c['id'],[dict(id=str(i)) for i in range(9)])
        app.set_policy(dict(version=1,required_paths=[['alice','reader']]),0)
        history=app.finding_history([s,candidate],at='2026-12-25T12:02:00Z')['payload']
        assert history['snapshots'][1]['introduced'] and history['decision']=='BLOCK'
        assert history['findings'][0]['snapshot_positions']==[1]
    finally:app.close()
