"""Free in-process scheduler for VACANCY DESK.

Runs from the existing single-instance Render web service. No Redis or paid
background worker is required. The service must remain a single Uvicorn process.
"""
import logging
from datetime import datetime, timezone, timedelta
from threading import Lock

from apscheduler.schedulers.background import BackgroundScheduler
from sqlalchemy.exc import IntegrityError

from _vd2_impl import (
    flask_app, DB, Schedule, ScheduleChat, Chat, Message, Delivery, dispatch_one
)

log = logging.getLogger("vacancy-desk.scheduler")
_scheduler = None
_start_lock = Lock()


def process_due_deliveries():
    """Create due delivery rows transactionally, then dispatch queued rows."""
    with flask_app.app_context():
        now = datetime.now(timezone.utc)

        due = (
            Schedule.query.filter_by(status="active")
            .filter(Schedule.next_run_at <= now)
            .order_by(Schedule.next_run_at.asc())
            .all()
        )

        for schedule in due:
            if schedule.end_at and now > schedule.end_at:
                schedule.status = "completed"
                continue

            slot = schedule.next_run_at

            # Do not accumulate an unbounded backlog when a campaign's previous
            # round is still being delivered to its selected chats. Skip this
            # cadence slot and keep the next future wall-clock slot.
            pending = (
                Delivery.query.filter_by(schedule_id=schedule.id)
                .filter(Delivery.status.in_(("queued", "in_progress")))
                .first()
            )
            if pending:
                # A round is still waiting to be delivered to all selected chats.
                # Do not create another round while this one is unfinished.
                if schedule.interval_seconds > 0:
                    next_slot = slot + timedelta(seconds=schedule.interval_seconds)
                    if next_slot <= now:
                        missed = int((now - next_slot).total_seconds() // schedule.interval_seconds) + 1
                        next_slot += timedelta(seconds=missed * schedule.interval_seconds)
                    schedule.next_run_at = next_slot
                continue

            message = DB.session.get(Message, schedule.message_id)

            if message:
                for link in ScheduleChat.query.filter_by(schedule_id=schedule.id).all():
                    chat = DB.session.get(Chat, link.chat_id)
                    if not chat or chat.access != "can_post":
                        continue

                    key = __import__("hashlib").sha256(
                        f"{schedule.id}:{chat.id}:{slot.isoformat()}".encode()
                    ).hexdigest()
                    row = Delivery(
                        schedule_id=schedule.id,
                        chat_id=chat.id,
                        message_id=message.id,
                        status="queued",
                        idempotency_key=key,
                        scheduled_for=slot,
                    )
                    try:
                        with DB.session.begin_nested():
                            DB.session.add(row)
                            DB.session.flush()
                    except IntegrityError:
                        # This slot was already recorded; never duplicate it.
                        continue

            if schedule.interval_seconds <= 0:
                schedule.status = "completed"
                schedule.paused_reason = None
            else:
                # Keep the configured wall-clock cadence instead of drifting from
                # the time this polling pass happened to execute. Skip missed slots
                # after an outage rather than sending a burst of stale messages.
                next_slot = slot + timedelta(seconds=schedule.interval_seconds)
                if next_slot <= now:
                    missed = int((now - next_slot).total_seconds() // schedule.interval_seconds) + 1
                    next_slot += timedelta(seconds=missed * schedule.interval_seconds)
                schedule.next_run_at = next_slot

        # Mark abandoned in-progress attempts unknown; never auto-send them again.
        stale = (
            Delivery.query.filter_by(status="in_progress")
            .filter(Delivery.started_at < now - timedelta(minutes=10))
            .all()
        )
        for row in stale:
            row.status = "unknown"
            row.error = (
                "Сервис перезапустился во время отправки. Результат неизвестен; "
                "автоматический повтор отключён."
            )

        DB.session.commit()

        # Deliver only due rows belonging to active schedules (or completed
        # one-time schedules). dispatch_one retains Telegram permission and
        # FloodWait safeguards and records each result in History.
        # Never overlap Telegram sends. The next queued message may start only
        # after the configured interval has elapsed since the previous attempt.
        in_progress = Delivery.query.filter_by(status="in_progress").first()
        queued = []
        if not in_progress:
            candidate = (
                Delivery.query.join(Schedule, Delivery.schedule_id == Schedule.id)
                .filter(Delivery.status == "queued")
                .filter(Delivery.scheduled_for <= now)
                .filter(
                    (Schedule.status == "active")
                    | ((Schedule.status == "completed") & (Schedule.interval_seconds == 0))
                )
                .order_by(Delivery.scheduled_for.asc(), Delivery.id.asc())
                .first()
            )

            if candidate:
                candidate_schedule = DB.session.get(Schedule, candidate.schedule_id)
                interval = max(0, int(candidate_schedule.interval_seconds or 0)) if candidate_schedule else 0
                last_attempt = (
                    Delivery.query.filter(Delivery.started_at.isnot(None))
                    .order_by(Delivery.started_at.desc(), Delivery.id.desc())
                    .first()
                )
                next_allowed_at = (
                    last_attempt.started_at + timedelta(seconds=interval)
                    if last_attempt and interval > 0
                    else now
                )
                if next_allowed_at <= now:
                    queued = [candidate]
                else:
                    log.info(
                        "Global dispatch interval active; next delivery allowed at %s UTC",
                        next_allowed_at.isoformat(),
                    )

        ids = [row.id for row in queued]

    for delivery_id in ids:
        try:
            dispatch_one(delivery_id)
        except Exception:
            log.exception("Unexpected delivery dispatch error: id=%s", delivery_id)


def start_scheduler():
    global _scheduler
    with _start_lock:
        if _scheduler and _scheduler.running:
            return
        _scheduler = BackgroundScheduler(timezone="UTC")
        _scheduler.add_job(
            process_due_deliveries,
            trigger="interval",
            seconds=15,
            id="vacancy-desk-inline-scheduler",
            max_instances=1,
            coalesce=True,
            misfire_grace_time=60,
        )
        _scheduler.start()
        log.info("Inline schedule processor started (15-second polling, one delivery per tick, no Redis).")


start_scheduler()
