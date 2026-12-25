# VACANCY DESK 2.0

A single-owner web dashboard for scheduled Telegram posts sent from the owner's personal Telegram account to channels and groups where that account has publishing permission.

## Included
- Private owner login; no public registration.
- Telethon MTProto sign-in with phone code and optional Telegram 2FA.
- Telegram StringSession encrypted before it is stored in PostgreSQL.
- Chat synchronization with a permission check and selectable destinations.
- Immediate one-off publishing to up to 10 selected chats, with sequential delivery and a pause on Telegram FloodWait.
- Message library plus one-time or recurring schedules (5, 30, or 60 minutes).
- APScheduler + RQ + Render Key Value queue.
- PostgreSQL idempotency keys and delivery logs.
- FloodWait pauses every schedule for the connected account. No automatic retries after uncertain results.
- Europe/Kyiv input with UTC timestamps stored in PostgreSQL.

## Render setup
`render.yaml` defines the web app, one background worker, PostgreSQL, and Redis-compatible Key Value. The worker uses a paid Starter plan; review the Blueprint plan before applying. The existing free PostgreSQL database has a scheduled expiry and is suitable only as a temporary deployment database. Arrange a persistent paid database before production use.

Required manual values: `ADMIN_EMAIL`, `ADMIN_PASSWORD`, `TELEGRAM_API_ID`, `TELEGRAM_API_HASH`. The two Telegram API values are configured by the owner in Render Environment. Never paste Telegram codes, 2FA passwords, or session strings into chat or source control.

## Local run
```bash
python -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
export SECRET_KEY='local-long-secret'
export SESSION_ENCRYPT_KEY='local-encryption-secret'
export ADMIN_EMAIL='owner@example.com'
export ADMIN_PASSWORD='change-this-password'
export DATABASE_URL='sqlite:///vacancy_desk_v2.db'
export REDIS_URL='redis://localhost:6379/0'
python app.py
```
Run Redis and `python worker.py` in a second terminal for scheduled publishing.

## Safety / reliability
- Only chats with a detected `can_post` permission are selectable.
- FloodWait pauses schedules; no attempt is made to bypass Telegram restrictions.
- A delivery with an uncertain network outcome is marked `unknown` and never automatically retried.
- A worker restart cannot re-send an already-started delivery.
- Use only chats where you have permission and follow Telegram's terms.
- Disconnect attempts to revoke the app's Telegram session and removes the encrypted local copy. Verify under Telegram > Settings > Devices.
