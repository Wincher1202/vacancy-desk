import logging
from datetime import datetime, timezone, timedelta
from hashlib import sha256
from threading import Thread
from time import sleep
from apscheduler.schedulers.background import BackgroundScheduler
from redis import Redis
from rq import Queue, Worker
from sqlalchemy.exc import IntegrityError
from app import flask_app, DB, Schedule, ScheduleChat, Chat, Message, Delivery, dispatch_one

logging.basicConfig(level=logging.INFO,format="%(asctime)s %(levelname)s %(message)s")

def enqueue_due_jobs():
    with flask_app.app_context():
        now=datetime.now(timezone.utc)
        redis=Redis.from_url(flask_app.config["REDIS_URL"],socket_connect_timeout=5,socket_timeout=5)
        queue=Queue("telegram-publishing",connection=redis,default_timeout=120)
        queued=[]
        for s in Schedule.query.filter_by(status="active").filter(Schedule.next_run_at<=now).all():
            if s.end_at and now>s.end_at:
                s.status="completed";continue
            slot=s.next_run_at
            for link in ScheduleChat.query.filter_by(schedule_id=s.id).all():
                c=DB.session.get(Chat,link.chat_id);m=DB.session.get(Message,s.message_id)
                if not c or c.access!="can_post" or not m:continue
                key=sha256(f"{s.id}:{c.id}:{slot.isoformat()}".encode()).hexdigest()
                row=Delivery(schedule_id=s.id,chat_id=c.id,message_id=m.id,status="queued",idempotency_key=key,scheduled_for=slot)
                try:
                    with DB.session.begin_nested():DB.session.add(row);DB.session.flush()
                    queued.append((row.id,key))
                except IntegrityError:continue
            if s.interval_seconds<=0:
                s.status="completed"
                s.paused_reason=None
            else:
                s.next_run_at=max(slot+timedelta(seconds=s.interval_seconds),now+timedelta(seconds=s.interval_seconds))
        DB.session.commit()
        for log_id,key in queued:queue.enqueue(dispatch_one,log_id,job_id="vd2-"+key,result_ttl=86400,failure_ttl=86400)
        # Re-enqueue only database rows that never reached Redis. Existing failed jobs are never retried.
        for row in Delivery.query.filter_by(status="queued").order_by(Delivery.created_at.asc()).limit(100).all():
            jid="vd2-"+row.idempotency_key;job=queue.fetch_job(jid)
            if job is None:queue.enqueue(dispatch_one,row.id,job_id=jid,result_ttl=86400,failure_ttl=86400)
            elif job.get_status(refresh=True)=="failed":
                row.status="unknown";row.error="Worker завершился до подтверждения результата. Автоповтор отключён."
        stale=Delivery.query.filter_by(status="in_progress").filter(Delivery.started_at<now-timedelta(minutes=10)).all()
        for row in stale:
            row.status="unknown";row.error="Worker остановился во время отправки. Результат неизвестен; автоматический повтор отключён."
        DB.session.commit()

def run_scheduler():
    scheduler=BackgroundScheduler(timezone="UTC")
    scheduler.add_job(enqueue_due_jobs,"interval",seconds=15,max_instances=1,coalesce=True,id="schedule-ticker")
    scheduler.start()
    while True:sleep(3600)

if __name__=="__main__":
    Thread(target=run_scheduler,daemon=True,name="schedule-ticker").start()
    redis=Redis.from_url(flask_app.config["REDIS_URL"],socket_connect_timeout=5,socket_timeout=5)
    Worker([Queue("telegram-publishing",connection=redis)],connection=redis).work(with_scheduler=False)
