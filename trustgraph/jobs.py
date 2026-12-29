"""One bounded worker. Restarted work is interrupted, never silently replayed."""
import queue,threading
from .common import Error,redact
from .extended import OPERATIONS

def operation_mapping(app):
    routes={
        'analyze':app.analysis,'diff':app.diff,'authorize':app.authorize,
        'cut':app.cut,'removal-plan':app.removal_plan,'apply-removal':app.apply_removal,
        'path':app.query,'gpu-start':app.gpu_start,'gpu-stop':app.gpu_stop,
        'revision-plan':app.revision_plan,'apply-revision':app.apply_revision,
    }
    routes.update({name:getattr(app,method) for name,method in OPERATIONS.items()})
    return routes

def dispatch(app,operation,data,cancel_event=None):
    routes=operation_mapping(app)
    if operation not in routes:raise Error('OPERATION','Unknown app operation')
    if operation in {'analyze','diff','authorize','gpu-start'} or operation in OPERATIONS:return routes[operation](**data,cancel_event=cancel_event)
    return routes[operation](**data)

class Worker:
    def __init__(self,app):
        self.app=app;self.queue=queue.Queue(8);self.events={};self.inputs={};self.lock=threading.Lock();self.closing=False
        for job in app.store.jobs():
            if job['status'] in {'QUEUED','RUNNING'}:app.store.job_update(job['id'],'INTERRUPTED',error=dict(code='RESTART',message='Work interrupted by restart; inspect committed records before resubmitting'))
        self.thread=threading.Thread(target=self.run,daemon=True);self.thread.start()
    def submit(self,operation,data):
        if operation not in operation_mapping(self.app):raise Error('OPERATION','Unknown operation')
        if not isinstance(data,dict):raise Error('INPUT','Operation input must be an object')
        with self.lock:
            if self.closing or self.queue.full():raise Error('BUSY','Work queue is full or shutting down')
            job=self.app.store.job_create(operation);event=threading.Event();self.events[job['id']]=event;self.inputs[job['id']]=(operation,data);self.queue.put_nowait((job['id'],operation,data,event));return job
    def cancel(self,identifier):
        with self.lock:
            job=self.app.store.job(identifier)
            if job['status'] not in {'QUEUED','RUNNING'}:return job
            event=self.events.get(identifier)
            if event:event.set()
            if job['status']=='RUNNING' and self.app._gpu:self.app._gpu.close()
            self.app.store.job_update(identifier,'CANCELLED',error=dict(code='CANCELLED',message='Cancelled; any already committed records remain available'))
            return self.app.store.job(identifier)
    def stop_gpu(self):
        try:required=self.app.policy_control()['policy']['require_gpu']
        except Error:required=True
        with self.lock:
            ids=[]
            for identifier,(operation,data) in self.inputs.items():
                needs=operation in {'gpu-start','review-report'} or operation in {'analyze','diff','authorize','contract-run','access-batch','contract-suite','access-diff','trace-gate','permit-issue','permit-consume','runbook-run','runbook-resume','reference-diff','promotion-plan','reference-assess'} and (required or data.get('review') or isinstance(data.get('policy'),dict) and data['policy'].get('require_gpu'))
                try:
                    if operation=='runbook-run':needs=needs or bool((self.app.store.get(data['book'],'runbook')['payload'].get('request_policy') or {}).get('require_gpu'))
                    elif operation=='runbook-resume':
                        checkpoint=self.app.store.get(data['checkpoint'],'runbook_checkpoint')['payload'];needs=needs or checkpoint['review'] or checkpoint['policy']['require_gpu']
                    elif operation=='permit-consume':
                        permit=self.app.store.get(data['permit'],'authorization_permit')['payload'];needs=needs or permit['policy']['require_gpu'] or permit.get('review_requested',False)
                except (Error,KeyError,AttributeError):needs=True
                if needs:ids.append(identifier)
            for identifier in ids:self.events[identifier].set()
        try:
            for identifier in ids:self.cancel(identifier)
        finally:
            if self.app._gpu:self.app._gpu.close()
        result=self.app.gpu_stop();return dict(result,cancelled_jobs=ids)
    def run(self):
        while True:
            item=self.queue.get()
            if item is None:self.queue.task_done();return
            identifier,operation,data,event=item
            try:
                with self.app.lock:
                    with self.lock:
                        if event.is_set():continue
                        self.app.store.job_update(identifier,'RUNNING')
                    def expire():
                        event.set()
                        if self.app._gpu:self.app._gpu.close()
                    timer=threading.Timer(240,expire);timer.daemon=True;timer.start()
                    try:
                        if event.is_set():raise Error('CANCELLED','Work cancelled before dispatch')
                        result=dispatch(self.app,operation,data,event)
                        if event.is_set():raise Error('CANCELLED','Work cancelled or exceeded its wall budget; inspect committed record effects')
                        with self.lock:
                            if event.is_set():raise Error('CANCELLED','Work cancelled after dispatch; inspect committed record effects')
                            self.app.store.job_update(identifier,'DONE',result=result)
                    finally:timer.cancel()
            except Exception as error:
                self.app.store.job_update(identifier,'CANCELLED' if event.is_set() else 'FAILED',error=dict(code=getattr(error,'code','ERROR'),message=redact(error)))
            finally:
                with self.lock:self.events.pop(identifier,None);self.inputs.pop(identifier,None)
                self.queue.task_done()
    def close(self):
        with self.lock:self.closing=True;ids=list(self.events)
        for identifier in ids:self.cancel(identifier)
        self.queue.put(None);self.thread.join(timeout=15)

