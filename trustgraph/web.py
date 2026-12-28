"""Authenticated loopback-only local HTTP; no repository code is executed."""
import base64,hmac,json,mimetypes,secrets,threading
from http.server import BaseHTTPRequestHandler,ThreadingHTTPServer
from urllib.parse import parse_qs,urlsplit
from .app import App
from .common import ROOT,Error,canonical,parse_json,redact
from .jobs import Worker

def make_server(directory=None,port=8791,manifest=None):
    app=App(directory,manifest);worker=Worker(app)
    def file_bytes(data,maximum=1048576):
        filename=data.get('filename')
        if not isinstance(filename,str) or not 1<=len(filename)<=160:raise Error('INPUT','Provide an actual bounded filename')
        if ('text' in data)==('content_base64' in data):raise Error('INPUT','Provide exactly one of text or content_base64')
        if 'text' in data:
            if not isinstance(data['text'],str):raise Error('INPUT','Text must be a string')
            raw=data['text'].encode('utf-8')
        else:
            if not isinstance(data['content_base64'],str):raise Error('INPUT','File bytes must be base64 text')
            try:raw=base64.b64decode(data['content_base64'],validate=True)
            except ValueError:raise Error('INPUT','Invalid base64 file bytes')
        if len(raw)>maximum:raise Error('SIZE','File exceeds its byte limit')
        return filename,raw
    class Server(ThreadingHTTPServer):
        daemon_threads=True
        def server_close(self):
            super().server_close();worker.close();app.close()
    class Handler(BaseHTTPRequestHandler):
        def log_message(self,*args):pass
        def send(self,value,status=200,content_type='application/json',download=None):
            raw=value if isinstance(value,bytes) else canonical(value).encode()
            self.send_response(status);self.send_header('Content-Type',content_type);self.send_header('Content-Length',str(len(raw)))
            for k,v in {'Cache-Control':'no-store','X-Content-Type-Options':'nosniff','Referrer-Policy':'no-referrer','Cross-Origin-Resource-Policy':'same-origin','Content-Security-Policy':"default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; font-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'"}.items():self.send_header(k,v)
            if download:self.send_header('Content-Disposition','attachment; filename="'+download+'"')
            self.end_headers();self.wfile.write(raw)
        def check(self,auth=False):
            expected='127.0.0.1:'+str(self.server.server_port)
            if self.headers.get('Host')!=expected:raise Error('HOST','Use the exact local app address')
            origin=self.headers.get('Origin')
            if origin is not None and origin!='http://'+expected:raise Error('ORIGIN','Cross-origin requests are refused')
            if auth and not hmac.compare_digest(self.headers.get('X-Trust-Token',''),self.server.token):raise Error('TOKEN','Refresh this local page to establish a session')
        def do_GET(self):
            try:
                self.check();url=urlsplit(self.path);query=parse_qs(url.query,strict_parsing=False)
                if url.path=='/api/session':return self.send(dict(token=self.server.token))
                if url.path.startswith('/api/'):
                    self.check(True)
                    def one(key):
                        if key not in query or len(query[key])!=1:raise Error('INPUT','Missing query parameter '+key)
                        return query[key][0]
                    if url.path=='/api/status':return self.send(app.status())
                    if url.path=='/api/capabilities':return self.send(app.capabilities())
                    if url.path=='/api/records':
                        query=parse_qs(url.query,keep_blank_values=True)
                        if set(query)-{'kind','snapshot','after','limit','watermark'}:raise Error('INPUT','Unknown record catalog filter')
                        options={key:one(key) for key in query}
                        if any(value=='' for value in options.values()):raise Error('INPUT','Record catalog filters cannot be empty')
                        for key in ['after','limit','watermark']:
                            if key in options:options[key]=int(options[key])
                        return self.send(app.records(**options))
                    if url.path=='/api/snapshots':return self.send(dict(snapshots=app.snapshots(),total=app.store.count('snapshot'),limit=100))
                    if url.path=='/api/verify':return self.send(app.store.integrity())
                    if url.path=='/api/operator-policy':return self.send(app.policy_control())
                    if url.path=='/api/snapshot':return self.send(app.snapshot(one('id')))
                    if url.path=='/api/report':return self.send(app.report(one('id')))
                    if url.path=='/api/jobs':return self.send(dict(jobs=app.store.jobs()))
                    if url.path=='/api/job':return self.send(app.store.job(one('id')))
                    if url.path=='/api/export':
                        fmt=one('format');identifier=one('id');raw,content=app.export(identifier,fmt);return self.send(raw,content_type=content,download=identifier+'.'+fmt)
                    raise Error('NOT_FOUND','API route does not exist')
                path={'/':'index.html','/app.js':'app.js','/style.css':'style.css'}.get(url.path)
                if not path:raise Error('NOT_FOUND','Page not found')
                return self.send((ROOT/'trustgraph/static'/path).read_bytes(),content_type={'html':'text/html; charset=utf-8','js':'text/javascript; charset=utf-8','css':'text/css; charset=utf-8'}[path.rsplit('.',1)[1]])
            except (Error,ValueError,TypeError,KeyError,OSError) as error:self.send(dict(error=redact(error),code=getattr(error,'code','ERROR')),404 if getattr(error,'code','')=='NOT_FOUND' else 400)
        def do_POST(self):
            try:
                self.check(True)
                if self.headers.get('Content-Type','').split(';')[0]!='application/json' or self.headers.get('Transfer-Encoding'):raise Error('CONTENT','Use a bounded JSON request')
                route=urlsplit(self.path).path;maximum=29360128 if route=='/api/bundle-intake' else 2097152
                size=int(self.headers.get('Content-Length','0'))
                if not 1<=size<=maximum:raise Error('SIZE','Request exceeds the bounded size for this route')
                self.connection.settimeout(10);data=parse_json(self.rfile.read(size))
                if not isinstance(data,dict):raise Error('INPUT','Object required')
                route=urlsplit(self.path).path
                if route=='/api/bundle-intake':
                    if not {'filename','content_base64'}<=set(data) or set(data)-{'filename','content_base64','expected_head'}:raise Error('INPUT','Provide actual evidence bytes and optional expected audit head')
                    return self.send(worker.submit('bundle-intake',data),202)
                if route=='/api/ingest':
                    if set(data)-{'filename','text','content_base64'}:raise Error('INPUT','Unknown file input field')
                    filename,raw=file_bytes(data);return self.send(app.ingest(raw=raw,filename=filename))
                if route=='/api/task':
                    if set(data)!={'operation','input'}:raise Error('INPUT','Expected operation and input')
                    return self.send(worker.submit(data['operation'],data['input']),202)
                if route=='/api/policy':
                    from . import model
                    from .common import sha
                    if set(data)-{'filename','text','content_base64'}:raise Error('INPUT','Unknown policy input field')
                    filename,raw=file_bytes(data,65536);policy=model.policy(model.parse(raw,filename))
                    return self.send(app.store.put('policy',dict(policy=policy,policy_sha256=sha(policy))))
                if route=='/api/trace':
                    if set(data)-{'snapshot','filename','text','content_base64','policy'} or 'snapshot' not in data:raise Error('INPUT','Provide an actual trace file and snapshot')
                    filename,raw=file_bytes(data);return self.send(app.trace(data['snapshot'],raw,filename,data.get('policy')))
                if route=='/api/source-check':
                    if set(data)-{'snapshot','filename','text','content_base64'} or 'snapshot' not in data:raise Error('INPUT','Provide an actual source file and snapshot')
                    filename,raw=file_bytes(data);return self.send(app.source_check(data['snapshot'],raw,filename))
                if route=='/api/policy-set':
                    if set(data)!={'policy','expected_revision'}:raise Error('INPUT','Provide policy and expected_revision')
                    return self.send(app.set_policy(data['policy'],data['expected_revision']))
                if route=='/api/gpu-stop':
                    if data:raise Error('INPUT','GPU stop takes an empty object')
                    return self.send(worker.stop_gpu())
                if route=='/api/cancel':return self.send(worker.cancel(data['id']))
                raise Error('NOT_FOUND','API route does not exist')
            except (Error,ValueError,TypeError,KeyError,OSError) as error:self.send(dict(error=redact(error),code=getattr(error,'code','ERROR')),400)
    try:server=Server(('127.0.0.1',port),Handler)
    except BaseException:worker.close();app.close();raise
    server.app=app;server.worker=worker;server.token=secrets.token_urlsafe(32);return server
