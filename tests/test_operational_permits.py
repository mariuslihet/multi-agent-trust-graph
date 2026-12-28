import json,threading,time
from datetime import datetime,timedelta,timezone
import pytest
from trustgraph.app import App
from trustgraph.common import Error
from advanced_inputs import internal_topology,put,request


def test_actual_permit_is_not_consumed_until_explicit_fresh_check_and_is_one_use(tmp_path):
    app=App(tmp_path/'state')
    try:
        s=put(app,internal_topology());permit=app.permit_issue(s,request())
        assert permit['kind']=='authorization_permit' and app.permit_status(permit['id'])['state']=='PENDING'
        consumed=app.permit_consume(permit['id'],permit['sha256'],request())
        assert consumed['kind']=='permit_consumption' and consumed['payload']['decision']=='ALLOW'
        assert app.permit_status(permit['id'])['terminal_record']==consumed['id']
        with pytest.raises(Error,match='CONSUMED'):app.permit_consume(permit['id'],permit['sha256'],request())
        with pytest.raises(Error):app.permit_revoke(permit['id'],permit['sha256'],'Too late to revoke')
        assert app.permit_audit([permit['id']])['payload']['valid'] and app._gpu is None
    finally:app.close()


def test_permits_reject_digest_request_context_revision_and_actual_expiry_changes(tmp_path):
    app=App(tmp_path/'state')
    try:
        t=internal_topology();t['edges'][0]['approval']='reviewed';s=put(app,t)
        p=app.permit_issue(s,request(),approvals=['reviewed'])
        with pytest.raises(Error):app.permit_consume(p['id'],'0'*64,request(),approvals=['reviewed'])
        with pytest.raises(Error):app.permit_consume(p['id'],p['sha256'],dict(request(),scope='delete'),approvals=['reviewed'])
        with pytest.raises(Error,match='assertions'):app.permit_consume(p['id'],p['sha256'],request())
        revoked=app.permit_revoke(p['id'],p['sha256'],'Actual operator revocation')
        assert app.permit_status(p['id'])['state']=='REVOKED'
        p=app.permit_issue(s,request(),approvals=['reviewed']);app.set_policy(dict(version=1,denied_scopes=['read']),0)
        assert app.permit_status(p['id'])['state']=='STALE_POLICY'
        with pytest.raises(Error):app.permit_consume(p['id'],p['sha256'],request(),approvals=['reviewed'])
        assert app.permit_issue(s,request(),approvals=['reviewed'])['kind']=='permit_denial'
    finally:app.close()


def test_permit_expires_on_the_real_clock_without_mocked_time(tmp_path):
    app=App(tmp_path/'state')
    try:
        s=put(app,internal_topology());p=app.permit_issue(s,request(),ttl_seconds=1)
        time.sleep(1.05)
        assert app.permit_status(p['id'])['state']=='EXPIRED'
        with pytest.raises(Error):app.permit_consume(p['id'],p['sha256'],request())
    finally:app.close()


def test_two_actual_threads_cannot_consume_the_same_permit(tmp_path):
    app=App(tmp_path/'state');results=[]
    try:
        s=put(app,internal_topology());p=app.permit_issue(s,request())
        def consume():
            try:results.append(app.permit_consume(p['id'],p['sha256'],request())['kind'])
            except Error as error:results.append(error.code)
        threads=[threading.Thread(target=consume) for _ in range(2)]
        for thread in threads:thread.start()
        for thread in threads:thread.join()
        assert sorted(results)==['PERMIT_CLOSED','permit_consumption'] and app.store.integrity()['valid']
        with app.store.db:app.store.db.execute('DELETE FROM permit_terminals WHERE permit=?',(p['id'],))
        with pytest.raises(Error,match='inventory'):app.permit_status(p['id'])
        with pytest.raises(Error):app.store.integrity()
    finally:app.close()


def test_consumption_survives_actual_state_reopen_and_never_reissues(tmp_path):
    directory=tmp_path/'state';app=App(directory)
    s=put(app,internal_topology());p=app.permit_issue(s,request());receipt=app.permit_consume(p['id'],p['sha256'],request());app.close()
    app=App(directory)
    try:
        assert app.permit_status(p['id'])['terminal_record']==receipt['id']
        with pytest.raises(Error):app.permit_consume(p['id'],p['sha256'],request())
        assert app.store.integrity()['valid']
    finally:app.close()


def test_current_edge_expiry_denies_consumption_even_with_live_permit(tmp_path):
    app=App(tmp_path/'state')
    try:
        topology=internal_topology();deadline=datetime.now(timezone.utc)+timedelta(seconds=2)
        topology['edges'][0]['expires_at']=deadline.isoformat();s=put(app,topology)
        permit=app.permit_issue(s,request(),ttl_seconds=60);assert permit['kind']=='authorization_permit'
        time.sleep(max(0,(deadline-datetime.now(timezone.utc)).total_seconds())+.05)
        denied=app.permit_consume(permit['id'],permit['sha256'],request())
        assert denied['kind']=='permit_denial' and app.permit_status(permit['id'])['state']=='PENDING'
        assert app.store.count('permit_consumption')==0 and app.store.integrity()['valid']
    finally:app.close()


def test_explicit_permit_review_unavailable_never_creates_or_consumes_a_grant(tmp_path):
    app=App(tmp_path/'state',manifest=tmp_path/'actual-missing-manifest.json')
    try:
        s=put(app,internal_topology());denied=app.permit_issue(s,request(),review=True)
        assert denied['kind']=='permit_denial' and app.store.count('authorization_permit')==0
        permit=app.permit_issue(s,request())
        denied=app.permit_consume(permit['id'],permit['sha256'],request(),review=True)
        assert denied['kind']=='permit_denial' and app.permit_status(permit['id'])['state']=='PENDING'
        assert app.gpu.process is None
    finally:app.close()
