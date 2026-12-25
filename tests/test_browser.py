"""Actual native headless Chrome interactions; no browser or API doubles."""
import base64,hashlib,json,os,subprocess,threading,time,urllib.request
from pathlib import Path
import pytest
from trustgraph.web import make_server
from browser_driver import CDP

pytestmark=[pytest.mark.browser,pytest.mark.skipif(os.environ.get('TRUST_BROWSER_TESTS')!='1',reason='Actual installed Chrome is opt-in')]

def test_real_black_white_browser_import_paths_analysis_remediation(topology_value,tmp_path):
    chrome=Path(os.environ.get('PROGRAMFILES','C:/Program Files'))/'Google/Chrome/Application/chrome.exe'
    assert chrome.exists(),'Installed Chrome is needed for this opt-in integration'
    server=make_server(tmp_path/'state',0);thread=threading.Thread(target=server.serve_forever);thread.start();profile=tmp_path/'chrome'
    process=subprocess.Popen([str(chrome),'--headless=new','--disable-gpu','--no-first-run','--no-default-browser-check','--remote-debugging-port=0','--user-data-dir='+str(profile),'about:blank'],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,creationflags=getattr(subprocess,'CREATE_NO_WINDOW',0));client=None
    try:
        portfile=profile/'DevToolsActivePort';end=time.monotonic()+25
        while not portfile.exists() and time.monotonic()<end:time.sleep(.1)
        port=int(portfile.read_text().splitlines()[0]);opener=urllib.request.build_opener(urllib.request.ProxyHandler({}));tabs=json.loads(opener.open(f'http://127.0.0.1:{port}/json/list').read());tab=next(t for t in tabs if t['type']=='page');client=CDP(tab['webSocketDebuggerUrl'])
        client.call('Page.navigate',dict(url=f'http://127.0.0.1:{server.server_port}'))
        client.wait("document.getElementById('audit-status').textContent==='Audit chain verified'")
        assert client.js("document.getElementById('graph-empty').hidden===false && document.querySelectorAll('.graph-node').length===0")
        actual_bytes=b'\xef\xbb\xbf'+json.dumps(topology_value,indent=2).replace('\n','\r\n').encode();actual_file=tmp_path/'actual-bom-topology.json';actual_file.write_bytes(actual_bytes)
        document=client.call('DOM.getDocument')['root']['nodeId'];input_node=client.call('DOM.querySelector',dict(nodeId=document,selector='#topology-file'))['nodeId']
        client.call('DOM.setFileInputFiles',dict(nodeId=input_node,files=[str(actual_file.resolve())]))
        client.wait("document.querySelectorAll('.graph-node').length===6")
        imported=server.app.store.list('snapshot')[0]
        assert imported['payload']['source']['sha256']==hashlib.sha256(actual_bytes).hexdigest() and imported['payload']['source']['bytes']==len(actual_bytes)
        assert client.js("document.getElementById('graph').getBoundingClientRect().height >= 390"),'Graph must actually be visible, not merely present in the DOM'
        source_node=client.call('DOM.querySelector',dict(nodeId=document,selector='#source-check-file'))['nodeId'];client.call('DOM.setFileInputFiles',dict(nodeId=source_node,files=[str(actual_file.resolve())]))
        client.wait("document.getElementById('source-check-result').textContent.includes('exact bytes match')")
        operations=tmp_path/'actual-revision.json';operations.write_text(json.dumps([dict(op='remove',kind='edge',id='invoke')]),encoding='utf-8')
        revision_node=client.call('DOM.querySelector',dict(nodeId=document,selector='#revision-file'))['nodeId'];client.call('DOM.setFileInputFiles',dict(nodeId=revision_node,files=[str(operations.resolve())]))
        client.wait("document.getElementById('revision-result').textContent.includes('Publish as a new snapshot')")
        policy=tmp_path/'actual-policy.json';policy.write_text(json.dumps(dict(version=1,max_delegation_hops=3)),encoding='utf-8')
        policy_node=client.call('DOM.querySelector',dict(nodeId=document,selector='#policy-file'))['nodeId'];client.call('DOM.setFileInputFiles',dict(nodeId=policy_node,files=[str(policy.resolve())]))
        client.wait("document.getElementById('enforce-policy').disabled===false")
        client.js("document.getElementById('enforce-policy').click()")
        client.wait("document.getElementById('control-state').textContent.includes('Enforced revision 1')")
        client.js("document.querySelector('#revision-result button').click()")
        client.wait("document.getElementById('notice').textContent.includes('policy changed')")
        assert client.js("document.querySelectorAll('#snapshot option').length===1")
        client.js("document.getElementById('path-source').value='records';document.getElementById('path-target').value='output';document.getElementById('path-mode').value='data';document.getElementById('find-path').click()")
        client.wait("document.getElementById('path-result').textContent.includes('read')")
        assert client.js("document.querySelectorAll('.graph-edge.selected').length===2")
        client.js("document.querySelector('[data-view=findings]').click();document.getElementById('use-gpu').checked=false;document.getElementById('analyze').click()")
        client.wait("document.getElementById('analysis-summary').textContent.includes('BLOCK')")
        client.js("[...document.querySelectorAll('.finding')].find(x=>x.textContent.includes('DATA LEAKAGE')).click()")
        client.js("[...document.querySelectorAll('#finding-detail button')].find(x=>x.textContent==='Find minimum edge cut').click()")
        client.wait("document.getElementById('finding-detail').textContent.includes('Verified cut')")
        client.js("[...document.querySelectorAll('#finding-detail button')].find(x=>x.textContent==='Preview removal plan').click()")
        client.wait("document.getElementById('finding-detail').textContent.includes('Create pruned snapshot')")
        client.js("[...document.querySelectorAll('#finding-detail button')].find(x=>x.textContent==='Create pruned snapshot').click()")
        client.wait("document.getElementById('notice').textContent.includes('original remains unchanged')")
        assert client.js("document.querySelectorAll('#snapshot option').length===2")
        assert client.js("document.getElementById('path-result').textContent===''"),'Old path observations must not be shown for a different snapshot'
        client.js("document.querySelector('[data-view=audit]').click()")
        client.wait("document.getElementById('jobs-list').textContent.includes('DONE')")
        client.js("document.querySelector('[data-view=explore]').click()")
        for width,height,name in [(1440,1080,'desktop'),(390,844,'mobile')]:
            client.call('Emulation.setDeviceMetricsOverride',dict(width=width,height=height,deviceScaleFactor=1,mobile=width<500));time.sleep(.2)
            assert client.js('document.documentElement.scrollWidth <= window.innerWidth'),name
            screen=client.call('Page.captureScreenshot',dict(format='png'));(tmp_path/(name+'.png')).write_bytes(base64.b64decode(screen['data']))
        urls=client.js("performance.getEntriesByType('resource').map(e=>e.name)")
        assert all(u.startswith(f'http://127.0.0.1:{server.server_port}/') for u in urls)
        assert server.app._gpu is None and server.app.store.verify()['valid']
    finally:
        if client:
            try:client.call('Browser.close')
            except (OSError,EOFError):pass
            client.sock.close()
        try:process.wait(timeout=5)
        except subprocess.TimeoutExpired:process.terminate();process.wait(timeout=5)
        server.shutdown();server.server_close();thread.join()
