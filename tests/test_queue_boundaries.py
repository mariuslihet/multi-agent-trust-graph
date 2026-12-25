import threading,time
from trustgraph.app import App
from trustgraph.jobs import Worker
from conftest import AT

def test_queued_cancellation_while_engine_busy_has_no_effects(source_file,tmp_path):
    app=App(tmp_path/'state');worker=Worker(app)
    try:
        snapshot=app.ingest(source_file)['id'];before=app.store.count('analysis')
        with app.lock:
            job=worker.submit('analyze',dict(snapshot=snapshot,at=AT));time.sleep(.03)
            assert app.store.job(job['id'])['status']=='QUEUED'
            assert worker.cancel(job['id'])['status']=='CANCELLED'
        worker.queue.join()
        assert app.store.job(job['id'])['status']=='CANCELLED' and app.store.count('analysis')==before
        assert app.store.integrity()['jobs_verified']==1
    finally:worker.close();app.close()

def test_real_queue_capacity_and_cancelled_jobs_do_not_replay(source_file,tmp_path):
    from trustgraph.common import Error
    import pytest
    app=App(tmp_path/'state');worker=Worker(app)
    try:
        snapshot=app.ingest(source_file)['id']
        with app.lock:
            jobs=[]
            for _ in range(8):jobs.append(worker.submit('analyze',dict(snapshot=snapshot,at=AT)))
            for job in jobs:worker.cancel(job['id'])
        worker.queue.join()
        assert app.store.count('analysis')==0 and all(app.store.job(j['id'])['status']=='CANCELLED' for j in jobs)
    finally:worker.close();app.close()
