import base64,hashlib,json,threading
import pytest
from trustgraph.client import Client
from trustgraph.common import Error
from trustgraph.web import make_server

def test_real_file_upload_and_source_check_preserve_exact_bytes(topology_value,tmp_path):
    raw=b'\xef\xbb\xbf'+json.dumps(topology_value,indent=2).replace('\n','\r\n').encode()
    server=make_server(tmp_path/'state',0);thread=threading.Thread(target=server.serve_forever);thread.start();c=Client(server.server_port)
    try:
        data=dict(filename='actual-bytes.json',content_base64=base64.b64encode(raw).decode());s=c.request('/api/ingest',data)
        assert s['payload']['source']['sha256']==hashlib.sha256(raw).hexdigest() and s['payload']['source']['bytes']==len(raw)
        check=c.request('/api/source-check',dict(data,snapshot=s['id']));assert check['payload']['raw_match']
        with pytest.raises(Error):c.request('/api/ingest',dict(data,text=raw.decode('utf-8')))
        with pytest.raises(Error):c.request('/api/ingest',dict(filename='bad.json',content_base64='%%%'))
        with pytest.raises(Error):c.request('/api/policy',dict(filename=[],text='{}'))
    finally:server.shutdown();server.server_close();thread.join()
