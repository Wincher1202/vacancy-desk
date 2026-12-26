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


def remove_legacy_coffee_message_schedule():
    """Cancel the obsolete one-line coffee message without touching current schedules."""
    legacy_text = "Хочеш підзаробити на каву? ☕️ Є пропозиція для тебе, пиши в особисті 🇺🇦"
    with flask_app.app_context():
        legacy = (
            Schedule.query.join(Message, Schedule.message_id == Message.id)
            .filter(Schedule.user_id == 1, Message.body == legacy_text)
            .all()
        )
        for schedule in legacy:
            if Delivery.query.filter_by(schedule_id=schedule.id, status="in_progress").first():
                schedule.status = "paused"
                schedule.paused_reason = "Стара розсилка отменена владельцем"
                Delivery.query.filter_by(schedule_id=schedule.id, status="queued").update(
                    {"status": "paused", "error": "Отменено: старая рассылка удалена"},
                    synchronize_session=False,
                )
                continue
            Delivery.query.filter_by(schedule_id=schedule.id, status="queued").update(
                {"status": "paused", "error": "Отменено: старая рассылка удалена"},
                synchronize_session=False,
            )
            Delivery.query.filter_by(schedule_id=schedule.id).update(
                {"schedule_id": None}, synchronize_session=False
            )
            DB.session.delete(schedule)
        if legacy:
            DB.session.commit()
            log.info("Canceled %s obsolete coffee-message schedule(s).", len(legacy))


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
        # Deliver one due message per chat in this scheduler pass.
        # Different chats may receive their scheduled messages in the same pass;
        # a single chat must never receive two queued messages back-to-back.
        in_progress_chat_ids = {
            row[0] for row in DB.session.query(Delivery.chat_id)
            .filter(Delivery.status == "in_progress").all()
        }
        candidates = (
            Delivery.query.join(Schedule, Delivery.schedule_id == Schedule.id)
            .filter(Delivery.status == "queued")
            .filter(Delivery.scheduled_for <= now)
            .filter(
                (Schedule.status == "active")
                | ((Schedule.status == "completed") & (Schedule.interval_seconds == 0))
            )
            .order_by(Delivery.scheduled_for.asc(), Delivery.id.asc())
            .all()
        )
        queued = []
        selected_chat_ids = set(in_progress_chat_ids)
        for row in candidates:
            if row.chat_id in selected_chat_ids:
                continue
            # Enforce the selected chat's own interval from its previous
            # successful delivery, even if legacy data contains duplicate schedules.
            schedule = DB.session.get(Schedule, row.schedule_id)
            if schedule and schedule.interval_seconds > 0:
                last_sent = (
                    Delivery.query.filter_by(chat_id=row.chat_id, status="sent")
                    .filter(Delivery.started_at.isnot(None))
                    .order_by(Delivery.started_at.desc())
                    .first()
                )
                if last_sent and last_sent.started_at:
                    last_sent_at = last_sent.started_at
                    if last_sent_at.tzinfo is None:
                        last_sent_at = last_sent_at.replace(tzinfo=timezone.utc)
                    if last_sent_at + timedelta(seconds=schedule.interval_seconds) > now:
                        continue
            queued.append(row)
            selected_chat_ids.add(row.chat_id)

        ids = [row.id for row in queued]

    for delivery_id in ids:
        try:
            dispatch_one(delivery_id)
        except Exception:
            log.exception("Unexpected delivery dispatch error: id=%s", delivery_id)


remove_legacy_coffee_message_schedule()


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
        log.info("Inline schedule processor started (15-second polling, one due delivery per chat per tick, no Redis).")


start_scheduler()
