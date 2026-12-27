import csv,io
from trustgraph.app import App
from advanced_inputs import internal_topology, put
from conftest import AT


def test_actual_finding_history_csv_preserves_metadata_without_fabricating_a_path(tmp_path):
    app=App(tmp_path/'state')
    try:
        t=internal_topology();first=put(app,t)
        t['edges']=[edge for edge in t['edges'] if edge['id']!='read-call'];second=put(app,t)
        app.set_policy(dict(version=1,required_paths=[['alice','reader']]),0)
        history=app.finding_history([first,second],at=AT)
        content,kind=app.export(history['id'],'csv');rows=list(csv.DictReader(io.StringIO(content.decode())))
        assert kind=='text/csv' and len(rows)==len(history['payload']['findings'])==1
        assert rows[0]['key']==history['payload']['findings'][0]['key'] and rows[0]['kind']=='REQUIRED_PATH_MISSING'
        assert all(rows[0][field]=='' for field in ['source','target','hops','edge_ids'])
        analysis=app.analysis(second,at=AT);normal,_=app.export(analysis['id'],'csv')
        assert list(csv.DictReader(io.StringIO(normal.decode())))[0]['kind']=='REQUIRED_PATH_MISSING'
    finally:app.close()
