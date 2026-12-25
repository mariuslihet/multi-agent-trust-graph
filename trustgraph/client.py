import json,time,urllib.request,urllib.error
from urllib.parse import urlencode
from .common import Error,canonical

class Client:
    def __init__(self,port=8791,timeout=300):
        if type(port)is not int or not 1<=port<=65535:raise Error('PORT','Invalid local port')
        self.base='http://127.0.0.1:'+str(port);self.timeout=timeout;self.opener=urllib.request.build_opener(urllib.request.ProxyHandler({}));self.token='';self.token=self.request('/api/session')['token']
    def request(self,path,data=None):
        if not path.startswith('/api/'):raise Error('PATH','Only local app API routes are allowed')
        req=urllib.request.Request(self.base+path,data=canonical(data).encode() if data is not None else None,headers={'Content-Type':'application/json','X-Trust-Token':self.token})
        try:
            with self.opener.open(req,timeout=self.timeout) as response:return json.load(response)
        except urllib.error.HTTPError as error:
            body=json.loads(error.read(65536));raise Error(body.get('code','HTTP'),body.get('error','Request failed')) from error
    def get(self,route,**query):return self.request('/api/'+route+('?' + urlencode(query) if query else ''))
    def task(self,operation,**data):
        if operation=='gpu-stop':return self.request('/api/gpu-stop',data)
        job=self.request('/api/task',dict(operation=operation,input=data));end=time.monotonic()+self.timeout
        while time.monotonic()<end:
            job=self.get('job',id=job['id'])
            if job['status']=='DONE':return job['result']
            if job['status'] in {'FAILED','CANCELLED','INTERRUPTED'}:raise Error(job['error']['code'],job['error'].get('message','Task failed'))
            time.sleep(.2)
        raise Error('WAIT_TIMEOUT','Inspect actual job '+job['id']+' before submitting it again')
